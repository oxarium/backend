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
- **Service**: what runs: `web` and `api` (HTTP, each with an address of its own), `worker` (runs
  on, without an address), `cron` (on a schedule, UTC). Defined in `oxarium.toml` or through the
  API; a deployment builds and releases all services of an environment at once.
- **Database**: managed Postgres, one per environment, reached through the DB router (no public
  endpoint). Roles: `migration` (owns everything; migrations and the command before a release),
  `app` (the app's own login), `readonly`. In a database made since 0.2.0 `app` may make and
  change tables too, as most frameworks expect. They belong to `migration` as well, so row level
  security binds `app` only with `FORCE ROW LEVEL SECURITY`, or where the project has said that its
  server obeys it. In an older database it reads and writes rows.
- **Data API**: the project's tables and functions over HTTPS, for its pages and for servers (`/rest/v1` at the project's
  address; code written with `supabase-js` stays as it is). Off until an admin switches it on; `oxa data-api enable` asks
  for that. A visitor reads or writes a table only where row level security is on and a policy lets them, so write the
  policies in the migration that makes the table.
- **Realtime**: a switch of its own in the Data API. Pages hear of messages and of who is there (`channel()`, `send()`,
  `track()`), and of rows as they change, in tables that a migration adds: `ALTER PUBLICATION supabase_realtime ADD TABLE …`.
  Whoever has the public key may join any channel that is not private. Who may be in a private one is what policies on
  `realtime.messages` say. `realtime.send` and `realtime.broadcast_changes` send from the database.
- **Repository**: the Git repository that a project may be linked to; an admin links it in the dashboard. The
  server fetches and builds it: with every push once its host tells the server of them, and with
  `oxa deploy --from-git`.
- **Add-on**: Redis, MySQL and others of the app store beside a project's own services, with backups of its
  own. Its address and its password are variables of the environment.
- **Disk**: a folder of a service that is there again after a deployment. Those of production are backed up
  each night.
- **Sandbox**: a container for code that nobody has read yet, such as a script that you have just written. It has no
  variables, keys or services of the project, the internet only when it is asked for, and it is gone when its time is
  over. A server that runs in it can have an address to open. `sandbox_run`, or `oxa sandbox run`; the scope `sandboxes:run` is enough, and nobody has to approve it.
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

RUNS = """\
## An app that runs here

- **It listens on `$PORT`**, on every address (`0.0.0.0`), not on `127.0.0.1` alone. A deployment goes
  live once `health.path` answers 2xx or 3xx, or without one once the port takes a connection. Until
  then, and when it never does, the version before keeps serving.
- **What it finds in its environment**: the environment's variables; `DATABASE_URL` (the role `app`)
  and `DATABASE_MIGRATION_URL` (the role `migration`) when there is a database; `PORT`; `OXARIUM_URL`,
  the public address to build links and callbacks from, and `OXARIUM_SERVICE_URL`, the service's own;
  `OXARIUM_ENVIRONMENT`, `OXARIUM_ENVIRONMENT_KIND`, `OXARIUM_PROJECT_ID`, `OXARIUM_SERVICE`,
  `OXARIUM_DEPLOYMENT_ID` and, when known, `OXARIUM_GIT_SHA`. A changed variable is taken with the next
  deployment or restart. A service whose build leaves only files gets none.
- **What it writes beside its code** is gone with the next deployment, and after it has slept. What has to
  stay goes into the database, into an object storage, or onto a disk (`disks` below; such a service runs as
  one instance).
- **It may sleep** when nobody uses it, and wakes with the next request, which waits meanwhile.
  `worker` never sleeps.
- **It is asked to end with `SIGTERM`**, and ended 10 seconds later.
- **Services of one environment** reach each other at `http://<service>.internal`, without a port.

`oxarium.toml` in the root of the repository is optional: without it there is one service, `web`, and
the build is found out as below. What it says counts for the version that it comes with. These are its
keys; an unknown one fails the deployment (`config_invalid`):

```toml
{config}
```

What is built when nothing names a `builder`, the first line that fits:

{detection}

A repository may hold several apps, or say in a compose file how its services belong together. Nothing has
to be written into it: the deployment ends with `detection_failed` or `start_command_required`, and its
`choice` lists what can run. Ask the user where it is not clear, then deploy once more:

- **some of the apps**, each as a service of its own: `oxa deploy --app web --app docs`, or `deploy_create`
  with `apps`;
- **everything in the compose file**, whose images the server builds: `oxa deploy --compose
  docker-compose.yml`, or `deploy_create` with `compose_file`. `apps_check` with the failed `deployment` says
  before that what the file creates and which values it asks for. The project keeps the file: every later
  push builds and runs it as it is then.

In production, what you choose becomes the project's with a person's yes. Say it with each deployment until then.

Of a project that it builds the server reads the code, its example of a `.env` and its framework, and sees to
what nobody has to be asked for. Neither do it by hand nor ask the user for it:

- **a database**, when the code works with PostgreSQL and the environment has none. The project's own names
  for the parts of its address (`DB_HOST`, `DB_PASSWORD` …) become variables like `DATABASE_URL`;
- **its tables**: what the framework has for that (`prisma migrate deploy`, `php artisan migrate`,
  `manage.py migrate`, `rails db:prepare` …) is the release command, unless `[release]` names another. It
  runs once, with the login of `migration` under the same names, `DATABASE_URL` too;
- **random keys** (`SECRET_KEY`, `JWT_SECRET`, `AUTH_SECRET` …), made once. A key of somebody else, such as
  `STRIPE_SECRET_KEY`, never;
- **its own address** under the names that the code has for it (`APP_URL`, `NEXTAUTH_URL`,
  `ALLOWED_HOSTS` …), while it is built and while it runs;
- **a disk** for a file of SQLite, or for what visitors send to a Rails application, with the first
  deployment of the service.

A variable that is set already is never touched. What a person has to decide stands in `needs` of the
deployment (`oxa deployments show`, `deploy_status`): values that nobody has set, an add-on that the code
works with, a disk to give, a variable that the build does not see.

A server whose `GET /v1/meta` does not list `builds` builds nothing itself: `oxa deploy` then builds on
your machine, with Docker. There it knows Next.js, Vite and Node.js, each with npm's `package-lock.json`;
everything else needs a `Dockerfile`, and none of the above is seen to.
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
    return spec["components"]["schemas"]["Approval"]["properties"]["action"]["enum"]


def runs():
    """RUNS with the configuration file and the table of builds as compute.md has them."""
    with open(os.path.join(CONTRACT, "compute.md"), encoding="utf-8") as f:
        text = f.read()
    config = re.search(r"^## Configuration in the repository.*?^```toml\n(.*?)^```", text, re.S | re.M)
    detection = re.search(r"^### Detection.*?(^\| Order .*?)\n\n", text, re.S | re.M)
    if not config or not detection:
        sys.exit("compute.md: the configuration file or the table of builds is not where it was")
    # The numbers of requirements are of no use here.
    lines = re.sub(r" \([A-Z]{2}-\d{2}\)", "", config.group(1)).rstrip()
    return RUNS.replace("{config}", lines).replace("{detection}", detection.group(1))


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
                # A backslash at the end of a line: Rust leaves it out, with the space before the next word.
                desc = re.sub(r"\\\n\s*", "", desc)
                tools.append((tool, re.sub(r"\s+", " ", desc.replace('\\"', '"'))))
    return sorted(set(tools))


def main():
    spec = load_openapi()
    version = spec.get("info", {}).get("version", "")
    situations = failure_situations()
    codes = problem_codes(spec)
    ops = operations(spec)
    actions = approval_actions(spec)
    commands = cli_commands()
    tools = mcp_tools()

    full = [f"# Oxarium for agents (API {version})\n",
            "The platform documentation for agents in one file: concepts, how an app runs, approvals, the `oxa` CLI, "
            "the MCP tools, the API operations and every problem code. Index: /llms.txt.\n",
            CONCEPTS, runs()]
    full.append("## Approvals\n")
    full.append("Requests from API tokens for these actions are held for a human decision (`202` with the `Approval`), "
                "those about an environment only in production; humans with the role act directly. A deployment "
                "is created and built first, and then stops at `awaiting_approval`:\n")
    for a in actions:
        full.append(f"- `{a}`")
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
             "- [Full documentation for agents](/llms-full.txt): concepts, how an app runs, approvals, CLI, MCP tools, "
             "API operations, problem codes",
             "- [OpenAPI](/openapi.yaml)",
             "- Per project: `GET /v1/projects/{id}/agents.md` (or `oxa agents-md`) describes one project\n",
             "## Sections of llms-full.txt\n",
             "- Concepts", "- An app that runs here", "- Approvals", "- CLI (`oxa`)", "- MCP tools (`oxa mcp`)",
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
