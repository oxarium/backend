#!/usr/bin/env python3
"""Writes `x-problem-codes: [...]` on every operation of contract/openapi.yaml, and
adds a status the code answers but the operation does not list as the shared
Problem response.

Best-effort static pass over the backend (stdlib only, run with `python3 -I`):

1. Index every `fn` of backend/src (test modules dropped, comments and string
   literals masked), with its module path, its `impl` type and the file's
   `use` aliases.
2. Read the router table (src/http/mod.rs): (method, path) -> handler fn.
3. From the handler, follow calls by name within the crate (path calls
   `module::f(`, `Type::f(`, `Self::f(`, bare `f(`, function references passed
   to `map_err`/`ok_or_else`/..., and method calls `.f(` when the crate has
   exactly one method of that name) up to MAX_DEPTH levels, collecting
   `ErrorCode::X` and the codes of the `AppError` constructors of
   src/error.rs, plus a few patterns (`Validator` -> validation_failed,
   `limits.x.check(` -> rate_limited, `caller.recent(&state)` ->
   recent_sign_in_required, Workspace DB errors -> database_unavailable).
4. Add the codes of the handler's extractors (Auth, Human, OperatorAuth,
   ApiJson, ...) and of the middleware by kind of route (CSRF, X-Change-Reason,
   in-flight limit), then filter what a route cannot answer.
5. Rewrite only the `x-problem-codes` lines (insert after the method line, or
   replace in place); lists are sorted. Rerunning gives the same file.

`--check` exits 1 when the file would change; `--report` prints the
cross-check against the documented response statuses; `--why METHOD PATH`
prints, for each code the pass finds, the call chain it came from.

Blind spots: calls through trait objects, closures stored in variables and
generic parameters are not followed; a method call `.f(` is followed only when
the receiver's name, the first argument's type or uniqueness picks one method;
errors a caller catches and replaces are still counted (see OVERRIDES), those
that it only logs are not where they are named (UNANSWERED);
calls deeper than MAX_DEPTH are not followed.
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(ROOT, "backend", "src")
OPENAPI = os.path.join(ROOT, "contract", "openapi.yaml")

MAX_DEPTH = 6

# Codes every operation can answer: a panic or a database error is `500
# internal`, and a request timeout is a bare 503 rendered from its status
# (`ErrorCode::for_status` -> internal).
UNIVERSAL = {"internal"}
# The in-flight limiter (http/inflight.rs) covers paths under /v1/.
INFLIGHT_PREFIX = "/v1/"
INFLIGHT_EXEMPT = {"/healthz", "/readyz"}
# Agent listener only (fleet-protocol.md): never on the public API.
AGENT_ONLY = {
    "join_token_invalid", "client_certificate_required", "certificate_expired", "node_revoked", "other_console",
}
# CSRF exemptions of http/middleware.rs `csrf`.
CSRF_EXEMPT = {"/webhooks/github", "/webhooks/git/{link_id}", "/webhooks/telegram", "/v1/registry/token"}

# Codes the contract asserted before this pass (kept unless the code shows
# them wrong).
SEED = {
    ("GET", "/v1/deployments/{deployment_id}/logs"): {"not_supported"},
    ("GET", "/v1/environments/{environment_id}/logs"): {"not_supported"},
    ("GET", "/v1/environments/{environment_id}/logs/stream"): {"not_supported"},
    ("GET", "/v1/environments/{environment_id}/domains"): {"not_supported"},
    ("POST", "/v1/environments/{environment_id}/domains"): {"not_supported"},
    ("GET", "/v1/domains/{domain_id}"): {"not_supported"},
    ("DELETE", "/v1/domains/{domain_id}"): {"not_supported"},
    ("POST", "/v1/domains/{domain_id}/verify"): {"not_supported"},
    ("GET", "/v1/projects/{project_id}/deploy-settings"): {"not_supported"},
    ("PATCH", "/v1/projects/{project_id}/deploy-settings"): {"not_supported"},
    ("GET", "/v1/projects/{project_id}/registry-credentials"): {"not_supported"},
    ("PUT", "/v1/projects/{project_id}/registry-credentials/{registry_host}"): {"not_supported"},
    ("DELETE", "/v1/projects/{project_id}/registry-credentials/{registry_host}"): {"not_supported"},
    ("GET", "/v1/registry/jwks"): {"not_supported"},
    # A GET, but as mighty as a POST: `service::terminals::allowed` asks for it.
    ("GET", "/v1/environments/{environment_id}/services/{service_id}/terminal"): {"mfa_setup_required"},
    ("POST", "/v1/environments/{environment_id}/webhooks"): {"webhook_limit_reached"},
    ("GET", "/v1/workspaces/{workspace_id}/users/{user_id}/balances"): {"ledger_not_enabled", "billing_not_ready"},
}

# Corrections the static pass cannot see: (method, path) -> (codes to drop, reason).
OVERRIDES = {
    ("GET", "/v1/projects/{project_id}/agents.md"): (
        {"auth_disabled", "auth_not_ready", "billing_not_ready", "compute_not_ready", "ledger_not_enabled"},
        "service::agents_md::optional() turns the 403/404/409 of each section into an omitted section",
    ),
    ("GET", "/v1/environments/{environment_id}/services/{service_id}/terminal"): (
        {"approval_invalid"},
        "service::commands::send() is given no approval: a terminal is for people only",
    ),
}

# Receivers whose name does not say their type: (receiver, method) -> type.
RECEIVERS = {("app", "refuse"): "Examined"}

# What fails in these is logged and not answered: what follows a commit, and what a push that has proven where it comes
# from sets off. The last one is only for people who are signed in, on the routes for long bodies (`long_bodies`).
UNANSWERED = {
    "effects::Effects::apply", "service::git::moved", "service::github::on_push", "service::github::on_pull_request",
    "service::github::on_delete", "service::github::on_installation", "http::uploads::Upload::read",
}

# Method names too common to resolve a `.name(` call by name alone.
METHOD_STOPLIST = {
    "get", "insert", "remove", "map", "check", "new", "len", "is_empty", "clone", "into", "from", "parse",
    "push", "contains", "iter", "next", "run", "send", "finish", "build", "apply", "load", "store", "take",
    "list", "update", "delete", "create", "set", "add", "name", "id", "as_str", "to_string", "fetch",
    "execute", "write", "read", "close", "open", "start", "stop", "wait", "lock", "call", "handle", "release",
    "error", "required", "event", "with", "and", "or", "filter", "resource", "project", "query", "value",
    "default", "validate", "encode", "decode", "key", "path", "url", "status", "kind", "code", "detail",
    # also methods of std, sqlx, tokio, serde, ... (the crate defines one of each)
    "begin", "commit", "rollback", "bytes", "clear", "connect", "copy", "deref", "exec", "expect", "fail",
    "floor", "hash", "json", "merge", "message", "number", "parts", "recv", "replace", "serialize", "serve",
    "text", "permit", "current", "env", "config", "any", "at", "label", "span", "skip", "input", "line",
    "link", "raw", "view", "step", "tick", "top", "mark", "source", "simple", "single", "lang", "form",
    "prefix", "port", "pipe", "bump", "as_ref", "into_inner", "to_vec", "to_json", "flow", "full", "p", "t",
    "h1", "href", "email", "password", "issuer", "subject", "section", "button", "days", "on", "previous",
    "recent", "routed", "runtime", "startup", "vars", "without", "again", "alive", "active", "action",
    "capacity", "captured", "epoch", "intersect", "meta", "pipeline", "render", "reply", "resolver",
    "sha256", "ticket", "tier", "weekday", "environment", "environments", "command", "csrf", "column",
}

STATUS_NAMES = {
    "BAD_REQUEST": 400, "UNAUTHORIZED": 401, "FORBIDDEN": 403, "NOT_FOUND": 404, "CONFLICT": 409,
    "PAYLOAD_TOO_LARGE": 413, "UNSUPPORTED_MEDIA_TYPE": 415, "UNPROCESSABLE_ENTITY": 422,
    "TOO_MANY_REQUESTS": 429, "INTERNAL_SERVER_ERROR": 500, "NOT_IMPLEMENTED": 501, "BAD_GATEWAY": 502,
    "SERVICE_UNAVAILABLE": 503, "GATEWAY_TIMEOUT": 504, "GONE": 410, "PRECONDITION_FAILED": 412,
    "LOCKED": 423, "PRECONDITION_REQUIRED": 428,
}

METHODS = ("get", "put", "post", "patch", "delete")


# --------------------------------------------------------------------- Rust


def mask(src):
    """Blanks comments and the contents of string/char literals (keeps offsets)."""
    out = list(src)
    n = len(src)
    i = 0

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    def ident_before(k):
        return k > 0 and (src[k - 1].isalnum() or src[k - 1] == "_")

    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif c in "rb" and not ident_before(i):
            m = re.match(r'(?:br|r)(#*)"', src[i:i + 70])
            if m:
                close = '"' + m.group(1)
                start = i + m.end()
                j = src.find(close, start)
                j = n if j < 0 else j
                blank(start, j)
                i = j + len(close)
            elif src.startswith('b"', i) or src.startswith("b'", i):
                i += 1
            else:
                i += 1
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            blank(i + 1, j)
            i = j + 1
        elif c == "'":
            m = re.match(r"'(?:\\u\{[0-9a-fA-F]+\}|\\x[0-9a-fA-F]{2}|\\.|[^\\'\n])'", src[i:i + 12])
            if m:
                blank(i + 1, i + m.end() - 1)
                i += m.end()
            else:
                i += 1  # lifetime
        else:
            i += 1
    return "".join(out)


def match_brace(text, open_idx):
    depth = 0
    for k in range(open_idx, len(text)):
        ch = text[k]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return k
    return len(text) - 1


def item_end(text, start):
    """End of the item starting at `start`: its `;` or the brace closing its block."""
    depth = 0
    for k in range(start, len(text)):
        ch = text[k]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif depth == 0 and ch == ";":
            return k
        elif depth == 0 and ch == "{":
            return match_brace(text, k)
    return len(text) - 1


def drop_tests(text):
    out = text
    for m in re.finditer(r"#\[cfg\(test\)\]", text):
        end = item_end(text, m.end())
        out = out[:m.start()] + re.sub(r"[^\n]", " ", out[m.start():end + 1]) + out[end + 1:]
    return out


def module_of(rel):
    parts = rel[:-3].split(os.sep)
    if parts[-1] == "mod":
        parts = parts[:-1]
    if parts in (["lib"], ["main"]):
        parts = []
    return tuple(parts)


def split_top(s, sep=","):
    parts, depth, cur = [], 0, ""
    for ch in s:
        if ch in "{(<":
            depth += 1
        elif ch in "})>":
            depth -= 1
        if ch == sep and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    return parts


class Fn:
    __slots__ = ("name", "module", "file", "impl", "sig", "body", "is_method", "start")

    def __init__(self, **kw):
        for k, v in kw.items():
            setattr(self, k, v)


class Crate:
    def __init__(self, src_dir):
        self.fns = []
        self.by_name = {}
        self.uses = {}  # file -> {alias: path tuple}
        self.globs = {}  # file -> [path tuple]
        self.modules = set()
        self.texts = {}
        paths = []
        for dirpath, _, files in os.walk(src_dir):
            for f in sorted(files):
                if f.endswith(".rs"):
                    path = os.path.join(dirpath, f)
                    paths.append((path, os.path.relpath(path, src_dir)))
                    self.modules.add(module_of(os.path.relpath(path, src_dir)))
        for path, rel in sorted(paths):
            with open(path, encoding="utf-8") as fh:
                self.index(rel, drop_tests(mask(fh.read())))
        for fn in self.fns:
            self.by_name.setdefault(fn.name, []).append(fn)

    def index(self, rel, text):
        module = module_of(rel)
        self.texts[rel] = text
        # impl / trait blocks
        impls = []
        for m in re.finditer(r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?(impl|trait)\b", text):
            k, depth = m.end(), 0
            while k < len(text):
                ch = text[k]
                if ch in "(<[":
                    depth += 1
                elif ch in ")>]":
                    if not (ch == ">" and text[k - 1] == "-"):
                        depth -= 1
                elif ch == ";" and depth <= 0:
                    k = -1
                    break
                elif ch == "{" and depth <= 0:
                    break
                k += 1
            if k < 0 or k >= len(text):
                continue
            header = text[m.end():k]
            header = re.sub(r"\bwhere\b.*", "", header, flags=re.S)
            if m.group(1) == "impl":
                h = header.strip()
                if h.startswith("<"):
                    d = 0
                    for idx, ch in enumerate(h):
                        d += ch == "<"
                        d -= ch == ">"
                        if d == 0:
                            h = h[idx + 1:]
                            break
                if re.search(r"\bfor\b", h):
                    h = re.split(r"\bfor\b", h, maxsplit=1)[1]
                h = re.sub(r"<.*", "", h.strip(), flags=re.S)
                tname = re.findall(r"\w+", h)
                tname = tname[-1] if tname else ""
            else:
                tname = (re.findall(r"\w+", header) or [""])[0]
            impls.append((k, match_brace(text, k), tname))
        # uses
        aliases, globs = {}, []
        for m in re.finditer(r"(?<![\w:])use\s+([^;]+);", text):
            self.parse_use(m.group(1), (), module, aliases, globs)
        self.uses[rel] = aliases
        self.globs[rel] = globs
        # fns
        for m in re.finditer(r"\bfn\s+([A-Za-z_]\w*)", text):
            k, depth = m.end(), 0
            while k < len(text):
                ch = text[k]
                if ch in "([":
                    depth += 1
                elif ch in ")]":
                    depth -= 1
                elif depth == 0 and ch in ";{":
                    break
                k += 1
            if k >= len(text) or text[k] == ";":
                continue
            end = match_brace(text, k)
            sig = text[m.start():k]
            impl = ""
            for a, b, t in impls:
                if a < m.start() < b:
                    impl = t  # innermost wins (later blocks start later)
            self.fns.append(Fn(name=m.group(1), module=module, file=rel, impl=impl, sig=sig,
                               body=text[k:end + 1], is_method=bool(re.search(r"\(\s*&?\s*(mut\s+)?self\b", sig)),
                               start=m.start()))

    def resolve_root(self, segs, module):
        segs = list(segs)
        if not segs:
            return ()
        if segs[0] == "crate":
            return tuple(segs[1:])
        if segs[0] == "self":
            return module + tuple(segs[1:])
        if segs[0] == "super":
            base = module
            while segs and segs[0] == "super":
                base = base[:-1]
                segs = segs[1:]
            return base + tuple(segs)
        if module + (segs[0],) in self.modules:
            return module + tuple(segs)
        return tuple(segs)

    def parse_use(self, tree, prefix, module, aliases, globs):
        tree = re.sub(r"\s+", " ", tree).strip()
        tree = re.sub(r"^pub(\([^)]*\))? ", "", tree)
        if "{" in tree:
            i = tree.index("{")
            head = [s.strip() for s in tree[:i].split("::") if s.strip()]
            inner = tree[i + 1:tree.rindex("}")]
            for part in split_top(inner):
                self.parse_use(part, prefix + tuple(head), module, aliases, globs)
            return
        alias = None
        m = re.match(r"^(.*?) as (\w+)$", tree)
        if m:
            tree, alias = m.group(1), m.group(2)
        segs = list(prefix) + [s.strip() for s in tree.split("::") if s.strip()]
        if not segs:
            return
        if segs[-1] == "*":
            globs.append(self.resolve_root(segs[:-1], module))
            return
        if segs[-1] == "self":
            segs = segs[:-1]
        if not segs:
            return
        aliases[alias or segs[-1]] = self.resolve_root(segs, module)


# --------------------------------------------------------------------- codes


def error_constructors(crate):
    """AppError constructor -> (codes, statuses), from src/error.rs."""
    text = crate.texts["error.rs"]
    code_str = {}
    m = re.search(r"pub fn as_str\(self\)[^{]*\{", text)
    # as_str bodies are masked (string literals): derive snake_case names instead.
    for v in re.findall(r"^\s{4}(\w+),?\s*$", text[:text.index("impl ErrorCode")], re.M):
        code_str[v] = re.sub(r"(?<!^)(?=[A-Z])", "_", v).lower()
    del m
    ctors = {}
    for fn in crate.fns:
        if fn.file == "error.rs" and fn.impl == "AppError":
            ctors[fn.name] = fn
    codes, statuses = {}, {}
    for name, fn in ctors.items():
        codes[name] = {code_str[c] for c in re.findall(r"ErrorCode::(\w+)", fn.body)}
        statuses[name] = {STATUS_NAMES[s] for s in re.findall(r"StatusCode::(\w+)", fn.body) if s in STATUS_NAMES}
    changed = True
    while changed:
        changed = False
        for name, fn in ctors.items():
            for callee in re.findall(r"Self::(\w+)", fn.body):
                if callee in codes and callee != name and not codes[callee] <= codes[name]:
                    codes[name] |= codes[callee]
                    changed = True
                if callee in statuses and not statuses[callee] <= statuses[name]:
                    statuses[name] |= statuses[callee]
                    changed = True
    statuses["conflict"] = {409}
    statuses["unprocessable"] = {422}
    for generic in ("new", "conflict", "unprocessable", "with_detail", "bare", "code", "status", "detail",
                    "is_pool_timeout"):
        codes[generic] = set()
    return code_str, codes, statuses


def code_statuses(crate, code_str, ctor_codes, ctor_status):
    """code -> statuses it is answered with anywhere in the crate."""
    out = {}
    for name, cs in ctor_codes.items():
        for c in cs:
            out.setdefault(c, set()).update(ctor_status.get(name, set()))
    for rel, text in crate.texts.items():
        for m in re.finditer(r"(?:AppError|Self)::(conflict|unprocessable)\(\s*ErrorCode::(\w+)", text):
            out.setdefault(code_str[m.group(2)], set()).add(409 if m.group(1) == "conflict" else 422)
        for m in re.finditer(r"(?:AppError|Self)::new\(\s*(?:http::)?StatusCode::(\w+),\s*ErrorCode::(\w+)", text):
            if m.group(1) in STATUS_NAMES:
                out.setdefault(code_str[m.group(2)], set()).add(STATUS_NAMES[m.group(1)])
    out.setdefault("bad_request", set()).update({400, 415})
    out.setdefault("internal", set()).update({500, 503})
    return out


def snake(name):
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def whole_name(fn):
    return "::".join(fn.module + ((fn.impl,) if fn.impl else ()) + (fn.name,))


class Collector:
    def __init__(self, crate):
        self.crate = crate
        self.code_str, self.ctor_codes, self.ctor_status = error_constructors(crate)
        self.methods = {}
        for fn in crate.fns:
            if fn.is_method:
                self.methods.setdefault(fn.name, []).append(fn)
        self.direct_cache = {}
        self.calls_cache = {}

    def direct(self, fn):
        key = id(fn)
        if key in self.direct_cache:
            return self.direct_cache[key]
        text = fn.sig + fn.body
        codes = set()
        if fn.file != "error.rs":
            codes |= {self.code_str[c] for c in re.findall(r"ErrorCode::(\w+)", text) if c in self.code_str}
            for c in re.findall(r"AppError::(\w+)", text):
                codes |= self.ctor_codes.get(c, set())
            if re.search(r"\bValidator\b", text):
                codes.add("validation_failed")
            if re.search(r"\blimits\.\w+\.check(_n)?\(", text):
                codes.add("rate_limited")  # `state.limits.x.check(` (Limiter::check)
            if re.search(r"\.recent\(\s*&?state\s*\)", text):
                codes.add("recent_sign_in_required")  # `caller.recent(&state)` (Caller::recent)
            if re.search(r"\b(DbError|DbResult)\b|\bwsdb::", text):
                codes.add("database_unavailable")
        self.direct_cache[key] = codes
        return codes

    def callees(self, fn):
        key = id(fn)
        if key in self.calls_cache:
            return self.calls_cache[key]
        crate = self.crate
        body = fn.body
        aliases = crate.uses.get(fn.file, {})
        found = []

        def module_fns(module, name):
            got = [f for f in crate.by_name.get(name, []) if f.module == module and not f.impl]
            if not got:
                # re-export: `pub use x::name;` in that module
                for rel, al in crate.uses.items():
                    if module_of(rel) == module and name in al:
                        target = al[name]
                        got = [f for f in crate.by_name.get(name, []) if f.module == target[:-1] and not f.impl]
                        break
            return got

        def type_fns(tname, name):
            return [f for f in crate.by_name.get(name, []) if f.impl == tname]

        for m in re.finditer(r"((?:[A-Za-z_]\w*::)+)([A-Za-z_]\w*)\s*(?:::<[^()]*?>\s*)?(\(|\))", body):
            segs = [s for s in m.group(1).split("::") if s]
            name = m.group(2)
            if m.group(3) == ")":
                # a function reference passed as an argument: `map_err(module::f)`
                pre = body[:m.start()].rstrip()
                if not re.search(r"(map_err|ok_or_else|or_else|unwrap_or_else|and_then|map)\($", pre):
                    continue
            if segs[0] in ("AppError", "ErrorCode", "std", "core", "alloc", "sqlx", "axum", "http", "serde",
                           "serde_json", "tokio", "uuid", "time", "tracing", "futures", "url", "reqwest"):
                continue
            if segs == ["Self"]:
                found += type_fns(fn.impl, name)
                continue
            if segs[0] in aliases:
                path = aliases[segs[0]] + tuple(segs[1:])
            elif segs[0] in ("crate", "self", "super"):
                path = crate.resolve_root(segs, fn.module)
            elif fn.module + (segs[0],) in crate.modules:
                path = fn.module + tuple(segs)
            elif (segs[0],) in crate.modules:
                path = tuple(segs)
            else:
                path = tuple(segs)
            if path and path[-1][:1].isupper():
                found += type_fns(path[-1], name)
            else:
                found += module_fns(path, name)
        for m in re.finditer(r"(?<![\w.:])([a-z_]\w*)\s*(\(|\))", body):
            name = m.group(1)
            if m.group(2) == ")":
                pre = body[:m.start()].rstrip()
                if not re.search(r"(map_err|ok_or_else|or_else|unwrap_or_else|and_then|map)\($", pre):
                    continue
            if name in ("fn", "if", "match", "while", "for", "return", "loop", "move", "in", "let", "async",
                        "await", "Some", "Ok", "Err", "matches", "where", "as", "mut", "ref", "impl", "dyn"):
                continue
            pre = body[max(0, m.start() - 3):m.start()]
            if pre.endswith("fn "):
                continue
            got = [f for f in crate.by_name.get(name, []) if f.module == fn.module and not f.is_method
                   and (not f.impl or f.impl == fn.impl)]
            if not got and name in aliases:
                path = aliases[name]
                got = module_fns(path[:-1], name) if path else []
            if not got:
                for g in crate.globs.get(fn.file, []):
                    got += module_fns(g, name)
            found += got
        for m in re.finditer(r"([\w:]*)\s*\.\s*([a-z_]\w*)\s*(?:::<[^()]*?>\s*)?\(", body):
            receiver, name = m.group(1).split("::"), m.group(2)
            cands = self.methods.get(name, [])
            if not cands:
                continue
            last = receiver[-1]
            if (last, name) in RECEIVERS:
                found += type_fns(RECEIVERS[(last, name)], name)
                continue
            if last == "self":
                found += [f for f in cands if f.impl == fn.impl]
                continue
            # `access.require(` -> Access::require; `Part::Deploys.require(` -> Part::require
            typed = [f for f in cands if f.impl and (
                (len(receiver) > 1 and receiver[-2] == f.impl)
                or (last and (snake(f.impl) == last or last.endswith("_" + snake(f.impl)))))]
            # ... and only types the caller's file can see: same module, named, or their module imported
            text = crate.texts[fn.file]
            typed = [f for f in typed if f.module == fn.module or re.search(r"\b%s\b" % re.escape(f.impl), text)
                     or any(p[:len(f.module)] == f.module for p in aliases.values())]
            if not typed:
                # `x.await?.require(Action::Y)`: the type of the first argument picks the method
                arg = re.match(r"\s*&?\s*([A-Z]\w*)::", body[m.end():m.end() + 80])
                if arg:
                    typed = [f for f in cands if re.search(r":\s*&?\s*%s\b" % arg.group(1), f.sig)]
            if typed:
                found += typed
            elif len(cands) == 1 and name not in METHOD_STOPLIST:
                found += cands
        if re.search(r"\bbodies\.read\(", body):
            found += type_fns("Refused", "into_response")  # why a body was not read (http::bodies)
        result = [f for f in found if f is not fn and f.file != "error.rs" and whole_name(f) not in UNANSWERED]
        self.calls_cache[key] = result
        return result

    def collect(self, root, why=None):
        """Codes reachable from `root`; `why` (a dict) gets code -> call chain."""
        codes = set(self.direct(root))
        parent = {id(root): None}
        names = {id(root): root}
        if why is not None:
            for c in codes:
                why.setdefault(c, [root])
        frontier = [root]
        for _ in range(MAX_DEPTH):
            nxt = []
            for fn in frontier:
                for callee in self.callees(fn):
                    if id(callee) in parent:
                        continue
                    parent[id(callee)] = fn
                    names[id(callee)] = callee
                    new = self.direct(callee) - codes
                    codes |= new
                    if why is not None:
                        for c in new:
                            chain, cur = [], callee
                            while cur is not None:
                                chain.append(cur)
                                cur = parent[id(cur)]
                            why[c] = chain[::-1]
                    nxt.append(callee)
            frontier = nxt
        return codes


# --------------------------------------------------------------------- router


def router_table(crate):
    text = crate.texts[os.path.join("http", "mod.rs")]
    aliases = crate.uses[os.path.join("http", "mod.rs")]
    routes = {}
    for m in re.finditer(r"\.route\(", text):
        start = m.end() - 1
        depth, k = 0, start
        while k < len(text):
            depth += text[k] == "("
            depth -= text[k] == ")"
            if depth == 0:
                break
            k += 1
        inner = text[start + 1:k]
        raw = crate_raw[os.path.join("http", "mod.rs")][start + 1:k]
        pm = re.match(r'\s*"([^"]*)"', raw)
        if not pm:
            continue
        path = pm.group(1)
        if "DefaultBodyLimit::max(" in inner:
            long_bodies.add(path)
        for hm in re.finditer(r"\b(get|post|put|patch|delete)\(\s*([\w:]+)\s*\)", inner):
            segs = hm.group(2).split("::")
            if segs[0] == "handlers":
                module = ("http", "handlers") + tuple(segs[1:-1])
            elif segs[0] in aliases:
                module = aliases[segs[0]] + tuple(segs[1:-1])
            else:
                module = ("http",) + tuple(segs[:-1])
            fns = [f for f in crate.by_name.get(segs[-1], []) if f.module == module and not f.impl]
            routes[(hm.group(1).upper(), path)] = fns[0] if fns else None
    return routes


def route_codes(method, path, fn, col):
    """Codes of one route, with the reasons of the cross-cutting ones."""
    sig = re.sub(r"\s+", " ", fn.sig)
    sig = sig[sig.find("("):sig.rfind(")") + 1] if "->" not in sig else sig[sig.find("("):sig.rfind("->")]
    unsafe = method != "GET"
    codes = col.collect(fn)
    codes -= AGENT_ONLY
    codes.discard("mfa_setup_required")
    codes.discard("csrf_rejected")
    cross = set(UNIVERSAL)
    if path.startswith(INFLIGHT_PREFIX) and path not in INFLIGHT_EXEMPT:
        cross.add("overloaded")
    auth = None
    if re.search(r"\bOperatorAuth\b", sig):
        auth = "operator"
        cross |= {"unauthenticated", "session_expired", "not_found"}
    elif re.search(r"\bHuman\b", sig):
        auth = "human"
        cross |= {"unauthenticated", "session_expired", "forbidden"}
    elif re.search(r"\bAuth\b", sig):
        auth = "any"
        cross |= {"unauthenticated", "session_expired"}
    if auth and unsafe:
        exempt = path.startswith(("/v1/auth/", "/v1/me", "/v1/invitations/"))
        if not exempt:
            cross.add("mfa_setup_required")
    if unsafe:
        cross.add("validation_failed")  # X-Change-Reason / X-Agent-* (middleware change_reason)
        if path not in CSRF_EXEMPT:
            cross.add("csrf_rejected")
    if re.search(r"\b(ApiJson|JsonBytes|OptionalJson|Bytes|Form|Json)\s*<|\bBytes\b", sig):
        cross |= {"bad_request", "payload_too_large"}
        if path in long_bodies:
            cross.add("request_timeout")  # nothing of it came for a while (http::uploads)
        if re.search(r"\b(ApiJson|OptionalJson|Json)\s*<", sig):
            cross.add("validation_failed")
    if re.search(r"Option\s*<\s*ApprovalId\s*>", sig):
        cross.add("approval_invalid")
    return codes | cross, codes, cross


# --------------------------------------------------------------------- openapi


def operations(lines):
    """[(method, path, method_line_idx, block_end_idx)]"""
    ops, path = [], None
    i = 0
    in_paths = False
    while i < len(lines):
        line = lines[i]
        if line.startswith("paths:"):
            in_paths = True
        elif re.match(r"^\S", line):
            in_paths = False
        if in_paths:
            m = re.match(r"^  (/\S*):\s*$", line)
            if m:
                path = m.group(1)
            m = re.match(r"^    (get|put|post|patch|delete):\s*$", line)
            if m and path:
                j = i + 1
                while j < len(lines) and (not lines[j].strip() or re.match(r"^ {6,}", lines[j])):
                    j += 1
                ops.append((m.group(1).upper(), path, i, j))
        i += 1
    return ops


PROBLEM_RESPONSE = "        '{status}': {{ $ref: '#/components/responses/Problem' }}"


def response_inserts(lines, a, b, statuses):
    """{line idx: [lines to insert before it]}: each missing status as the shared
    Problem response, before the first documented status above it, else at the
    end of the operation's `responses:` block."""
    start = next((k for k in range(a, b) if lines[k] == "      responses:"), None)
    if start is None:
        return {}
    end = start + 1
    while end < b and (lines[end].startswith("        ") or not lines[end].strip()):
        end += 1
    while end - 1 > start and not lines[end - 1].strip():
        end -= 1
    documented = []
    for k in range(start + 1, end):
        m = re.match(r"^        '(\d{3})':", lines[k])
        if m:
            documented.append((int(m.group(1)), k))
    out = {}
    for status in sorted(statuses):
        before = next((k for s, k in documented if s > status), end)
        out.setdefault(before, []).append(PROBLEM_RESPONSE.format(status=status))
    return out


def documented_statuses(lines, a, b):
    out = set()
    for line in lines[a:b]:
        m = re.match(r"^        '(\d{3})':", line)
        if m:
            out.add(int(m.group(1)))
    return out


crate_raw = {}
# Paths whose route takes a longer body than the others (filled by `router_table`).
long_bodies = set()


def main():
    check = "--check" in sys.argv
    explain = sys.argv[sys.argv.index("--why") + 1:sys.argv.index("--why") + 3] if "--why" in sys.argv else None
    report = "--report" in sys.argv
    for dirpath, _, files in os.walk(SRC):
        for f in files:
            if f.endswith(".rs"):
                p = os.path.join(dirpath, f)
                with open(p, encoding="utf-8") as fh:
                    crate_raw[os.path.relpath(p, SRC)] = fh.read()
    crate = Crate(SRC)
    col = Collector(crate)
    statuses = code_statuses(crate, col.code_str, col.ctor_codes, col.ctor_status)
    routes = router_table(crate)
    known = set(col.code_str.values())
    if explain:
        fn = routes[(explain[0].upper(), explain[1])]
        why = {}
        col.collect(fn, why)
        for code in sorted(why):
            print(f"{code}: " + " -> ".join(whole_name(f) for f in why[code]))
        return 0

    with open(OPENAPI, encoding="utf-8") as fh:
        original = fh.read()
    lines = original.split("\n")
    enum = set()
    m = re.search(r"\n    Problem:\n      type: object\n(?:.*\n)*?          enum:\n((?:            - \w+\n)+)", original)
    if m:
        enum = set(re.findall(r"- (\w+)", m.group(1)))

    ops = operations(lines)
    edits = {}  # line idx -> ("replace"|"insert", text)
    before = {}  # line idx -> lines inserted before it (missing Problem responses)
    notes = []
    used = set()
    for method, path, mi, end in ops:
        existing = None
        for k in range(mi + 1, end):
            if re.match(r"^      x-problem-codes:", lines[k]):
                existing = k
        fn = routes.get((method, path))
        if fn is None:
            notes.append(f"no handler: {method} {path}")
            continue
        codes, found, cross = route_codes(method, path, fn, col)
        seed = SEED.get((method, path), set())
        if seed - codes:
            notes.append(f"seeded (not found by the pass) {method} {path}: {sorted(seed - codes)}")
        codes |= seed & known
        if (method, path) in OVERRIDES:
            codes -= OVERRIDES[(method, path)][0]
            found = found - OVERRIDES[(method, path)][0]
        bad = codes - known
        if bad:
            notes.append(f"unknown codes dropped {method} {path}: {sorted(bad)}")
            codes -= bad
        if enum and codes - enum:
            notes.append(f"not in Problem.code enum ({method} {path}): {sorted(codes - enum)}")
        used |= codes
        text = "      x-problem-codes: [" + ", ".join(sorted(codes)) + "]"
        if existing is not None:
            edits[existing] = ("replace", text)
        else:
            edits[mi] = ("insert", text)
        doc = documented_statuses(lines, mi, end)
        specific = found - {"internal", "validation_failed", "not_found", "forbidden", "unauthenticated"}
        got = set()
        for c in specific:
            got |= statuses.get(c, set())
        missing = sorted(s for s in got - doc if s not in (500, 401))
        # A status the code answers is documented as the shared Problem response.
        for idx, extra in response_inserts(lines, mi, end, missing).items():
            before.setdefault(idx, []).extend(extra)
        if report:
            have = set()
            for c in codes:
                have |= statuses.get(c, set())
            uncovered = sorted(s for s in doc if s >= 400 and s not in have)
            if missing:
                why = {s: sorted(c for c in specific if s in statuses.get(c, set())) for s in missing}
                notes.append(f"undocumented status {method} {path}: {why}")
            if uncovered:
                notes.append(f"documented status without a code {method} {path}: {uncovered}")

    out = []
    for idx, line in enumerate(lines):
        out.extend(before.get(idx, []))
        if idx in edits and edits[idx][0] == "replace":
            out.append(edits[idx][1])
            continue
        out.append(line)
        if idx in edits and edits[idx][0] == "insert":
            out.append(edits[idx][1])
    result = "\n".join(out)
    if report:
        for n in notes:
            print(n)
        print(f"{len(ops)} operations, {len(edits)} lists, {len(used)} codes used: {' '.join(sorted(used))}")
        print(f"unused codes: {' '.join(sorted(known - used))}")
    if result == original:
        return 0
    if check:
        print("contract/openapi.yaml: x-problem-codes out of date")
        return 1
    with open(OPENAPI, "w", encoding="utf-8") as fh:
        fh.write(result)
    print(f"updated {len(edits)} operations")
    return 0


if __name__ == "__main__":
    sys.exit(main())
