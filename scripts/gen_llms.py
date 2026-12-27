#!/usr/bin/env python3
"""Builds the agent documents (insights.md "Agent documents", AG-06):
src/docs/llms.txt (an index) and src/docs/llms-full.txt (the full text),
from the contract (openapi.yaml, the "Failure mapping" tables) and the
CLI's source (clap commands, MCP tool attributes). Run at release time from
backend/: `python3 scripts/gen_llms.py` (reads ../contract and ../cli; needs
PyYAML). The output is committed and compiled into the control plane."""

import gzip
import os
import re
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
ROOT = os.path.dirname(BACKEND)
CONTRACT = os.path.join(ROOT, "contract")
CLI = os.path.join(ROOT, "cli")
OUT = os.path.join(BACKEND, "src", "docs")
LIMIT = 200 * 1024

CONCEPTS = """\
## Concepts

- **Workspace**: the account of a team. Members have a role (owner, admin, developer, viewer);
  API tokens have scopes and may be pinned to one project. Billing, end users and their
  Workspace DB belong to the workspace.
- **Project**: one app. It has environments: one `production` and any number of previews.
  `Project.ref` is its public id (also its OIDC client id for end-user sign-in).
- **Environment**: variables (values are write-only: nobody reads them back), services,
  domains, an optional managed Postgres database, deployments.
- **Service**: what runs: `web` (HTTP, gets a hostname), `worker`, `cron`, `static`. Defined
  in `oxa.toml` or through the API; a deployment builds and releases all services of an
  environment at once.
- **Database**: managed Postgres, one per environment, reached through the DB router (no public
  endpoint). Roles: `migration` (DDL, migrations), `app` (DML), `readonly`. Migrations run as
  part of a release.
- **Workspace DB**: the workspace's own database for end users (`auth.*`), balances (`ledger.*`)
  and payments (`billing.*`). Projects read it through views (`auth.users_view`,
  `ledger.balances_view`, …), never the tables.
- **End users**: the people who sign in to the workspace's apps, on the workspace's sign-in host
  (OIDC with PKCE; email code, password, Google; a `supabase-js` adapter at `/auth/v1`).
- **Approvals**: risky changes requested by an API token are held as an approval request that a
  human owner or admin decides in the dashboard. A held request answers `202` with the
  `Approval`; poll `GET /v1/approvals/{id}` or wait with `oxa approvals wait`.
- **Imports**: from Biome, Supabase and Vercel into a preview environment, verified, then cut
  over to production after an approval.
- **Errors** are `application/problem+json` with a stable `code` and a `doc_url` pointing to
  the section of this file about that code. Field errors are in `errors[]`
  (`{field, code}`). Every response carries `X-Request-Id`; the problem carries `request_id`.
"""


def kebab(name):
    return re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower()


def load_openapi():
    with open(os.path.join(CONTRACT, "openapi.yaml"), encoding="utf-8") as f:
        return yaml.safe_load(f)


def operations(spec):
    by_tag = {}
    for path, item in spec.get("paths", {}).items():
        for method in ("get", "post", "put", "patch", "delete"):
            op = item.get(method)
            # The hosted cloud's own operations (x-cloud): a self-hosted install has none.
            if not op or op.get("x-cloud"):
                continue
            tag = (op.get("tags") or ["other"])[0]
            by_tag.setdefault(tag, []).append((path, method.upper(), op.get("summary", "").strip()))
    return by_tag


def approval_actions(spec):
    schemas = spec.get("components", {}).get("schemas", {})
    for name in ("ApprovalAction",):
        if name in schemas:
            return schemas[name].get("enum", []), schemas[name].get("description", "")
    return [], ""


def problem_codes(spec):
    problem = spec["components"]["schemas"]["Problem"]
    return problem["properties"]["code"]["enum"]


def failure_situations():
    """code -> [(status, situation, file)] from every contract table row
    whose answer names `NNN code`."""
    found = {}
    pattern = re.compile(r"`(\d{3}) ([a-z_]+)`")
    for name in sorted(os.listdir(CONTRACT)):
        if not name.endswith(".md"):
            continue
        with open(os.path.join(CONTRACT, name), encoding="utf-8") as f:
            for line in f:
                if not line.startswith("|") or line.startswith("| ---"):
                    continue
                cells = [c.strip() for c in line.strip().strip("|").split("|")]
                if len(cells) < 2:
                    continue
                for status, code in pattern.findall(" ".join(cells[1:])):
                    situation = re.sub(r"\s+", " ", cells[0]).strip()
                    found.setdefault(code, []).append((status, situation, name))
    return found


def cli_commands():
    """(command line, help) pairs from cli/src/cli.rs: top-level commands and
    one level of subcommands."""
    with open(os.path.join(CLI, "src", "cli.rs"), encoding="utf-8") as f:
        src = f.read()
    enums = {}
    for m in re.finditer(r"pub enum (\w+) \{(.*?)\n\}", src, re.S):
        variants = []
        doc = []
        depth = 0
        for raw in m.group(2).split("\n"):
            line = raw.strip()
            if depth == 0 and line.startswith("///"):
                doc.append(line[3:].strip())
                continue
            if depth == 0 and line.startswith("#["):
                continue
            vm = re.match(r"([A-Z]\w*)\s*(\((?:Box<)?(\w+)>?\))?\s*([{,]|$)", line) if depth == 0 else None
            if vm:
                variants.append((vm.group(1), vm.group(3), " ".join(doc)))
                doc = []
            depth += line.count("{") - line.count("}")
            if depth < 0:
                depth = 0
        enums[m.group(1)] = variants
    # `Db(DbArgs)`: an Args struct whose `#[command(subcommand)]` field names the enum.
    for m in re.finditer(r"pub struct (\w+) \{(.*?)\n\}", src, re.S):
        sm = re.search(r"#\[command\(subcommand\)\]\s*pub \w+: (?:Option<)?(\w+)", m.group(2))
        if sm and sm.group(1) in enums:
            enums[m.group(1)] = enums[sm.group(1)]
    lines = []
    for name, inner, help_text in enums.get("Command", []):
        cmd = kebab(name)
        sub = enums.get(inner or "", [])
        if sub:
            lines.append((f"oxa {cmd}", help_text))
            for sname, _, shelp in sub:
                lines.append((f"oxa {cmd} {kebab(sname)}", shelp))
        else:
            lines.append((f"oxa {cmd}", help_text))
    return lines


def mcp_tools():
    tools = []
    pattern = re.compile(r'#\[tool\(\s*name\s*=\s*"([a-z_.]+)",\s*description\s*=\s*"((?:[^"\\]|\\.)*)"', re.S)
    for name in sorted(os.listdir(os.path.join(CLI, "src", "mcp"))):
        if not name.endswith(".rs"):
            continue
        with open(os.path.join(CLI, "src", "mcp", name), encoding="utf-8") as f:
            for tool, desc in pattern.findall(f.read()):
                tools.append((tool, re.sub(r"\s+", " ", desc.replace('\\"', '"'))))
    return sorted(set(tools))


def main():
    spec = load_openapi()
    version = spec.get("info", {}).get("version", "")
    situations = failure_situations()
    codes = problem_codes(spec)
    ops = operations(spec)
    actions, actions_doc = approval_actions(spec)
    commands = cli_commands()
    tools = mcp_tools()

    full = [f"# Oxarium for agents (API {version})\n",
            "The platform documentation for agents in one file: concepts, approvals, the `oxa` CLI, "
            "the MCP tools, the API operations and every problem code. Index: /llms.txt.\n",
            CONCEPTS]
    full.append("## Approvals\n")
    full.append("Requests from API tokens for these actions are held for a human decision "
                "(`202 Approval`); humans with the role act directly:\n")
    for a in actions:
        full.append(f"- `{a}`")
    if actions_doc:
        full.append(f"\n{actions_doc.strip()}")
    full.append("")
    full.append("## CLI (`oxa`)\n")
    full.append("Secrets are never arguments: they come from the environment, a hidden prompt or stdin. "
                "`--json` gives machine output; `oxa <command> --help` has every flag.\n")
    for cmd, help_text in commands:
        full.append(f"- `{cmd}`: {help_text}" if help_text else f"- `{cmd}`")
    full.append("")
    full.append("## MCP tools (`oxa mcp`)\n")
    for tool, desc in tools:
        full.append(f"- `{tool}`: {desc}")
    full.append("")
    full.append("## API operations\n")
    full.append("Bearer token in `Authorization`. JSON bodies; lists page with `cursor` and `limit`.\n")
    for tag in sorted(ops):
        full.append(f"### {tag}\n")
        for path, method, summary in sorted(ops[tag]):
            full.append(f"- `{method} {path}`: {summary}" if summary else f"- `{method} {path}`")
        full.append("")
    full.append("## Problem codes\n")
    full.append("Each code below is the target of `doc_url` (`/llms-full.txt#<code>`).\n")
    for code in codes:
        full.append(f"### {code}\n")
        rows = situations.get(code, [])
        if rows:
            seen = set()
            for status, situation, source in rows:
                key = (status, situation)
                if key in seen:
                    continue
                seen.add(key)
                full.append(f"- {status}: {situation} ({source.removesuffix('.md')})")
        else:
            full.append("- See the operation's own description in the API reference.")
        full.append("")
    full_text = "\n".join(full).rstrip() + "\n"

    index = [f"# Oxarium (API {version})\n",
             "> An open-source platform for apps: deploy, managed Postgres, end-user sign-in, "
             "balances and payments, approvals for agents.\n",
             "## Docs\n",
             "- [Full documentation for agents](/llms-full.txt): concepts, approvals, CLI, MCP tools, "
             "API operations, problem codes",
             "- [OpenAPI](/openapi.yaml)",
             "- Per project: `GET /v1/projects/{id}/agents.md` (or `oxa agents-md`) describes one project\n",
             "## Sections of llms-full.txt\n",
             "- Concepts", "- Approvals", "- CLI (`oxa`)", "- MCP tools (`oxa mcp`)",
             "- API operations: " + ", ".join(sorted(ops)), "- Problem codes"]
    index_text = "\n".join(index) + "\n"

    if len(full_text.encode()) > LIMIT:
        sys.exit(f"llms-full.txt is {len(full_text.encode())} bytes, over {LIMIT}")
    os.makedirs(OUT, exist_ok=True)
    for name, text in (("llms.txt", index_text), ("llms-full.txt", full_text)):
        with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
            f.write(text)
        print(f"{name}: {len(text.encode())} bytes")
    # mtime=0: the same text gives the same bytes, so the file only changes with the text.
    with open(os.path.join(OUT, "llms-full.txt.gz"), "wb") as f:
        f.write(gzip.compress(full_text.encode(), compresslevel=9, mtime=0))
    print(f"llms-full.txt.gz: {os.path.getsize(os.path.join(OUT, 'llms-full.txt.gz'))} bytes")
    print(f"{len(codes)} codes ({sum(1 for c in codes if c in situations)} with situations), "
          f"{len(commands)} commands, {len(tools)} tools, {sum(len(v) for v in ops.values())} operations")


if __name__ == "__main__":
    main()
