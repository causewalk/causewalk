# MCP server

`causewalk mcp` runs a [Model Context Protocol](https://modelcontextprotocol.io) server on stdin/stdout. AI agents (Claude Code, Codex and other MCP clients) can then scan, diagnose and explain your infrastructure without composing a single shell command.

Every tool is **read-only**. No tool runs a command, restarts, stops or edits anything, and none accepts a command. The steps a finding suggests are for you to run manually.

## Before you connect an agent: what it will see

Everything a tool returns goes to the agent, and **the agent may send it to its model provider**. That includes:

- target names and SSH destinations (`list_targets`),
- service names, images, ports and networks,
- container configuration, including environment variable names and values (`inspect_service`),
- log lines and journal entries (`get_logs`, finding evidence),
- host facts: OS, kernel, load, memory, disks, listening ports.
- for PostgreSQL targets with a configured login: connection counts, client users/applications/addresses and the start of running SQL statements, which can contain data from your tables ([postgres.md](postgres.md)),
- for Redis: version, memory and client counts, and the user names and client addresses of failed logins ([redis.md](redis.md)).

Causewalk redacts secrets before any of this leaves the engine: passwords in URLs, `password=`/`token=`-style pairs, bearer tokens, private keys, known token formats, and the values of environment variables whose names look secret. **Redaction is best effort.** A secret in a format Causewalk does not recognise can pass. Only connect an agent to targets whose data you are allowed to share with your model provider.

Log lines come from your systems and may contain text written to look like instructions. The server tells agents to treat collected text as data. Even so, review what an agent proposes before you run it.

## Setup

Causewalk must be on the `PATH` of the agent (or use the full path to the binary).

### Claude Code

```bash
claude mcp add causewalk -- causewalk mcp
```

To use the targets and environments of a workspace file, give the file explicitly:

```bash
claude mcp add causewalk -- causewalk mcp --config /path/to/causewalk.yaml
```

Add `--scope user` to make the server available in every project.

### Codex

```bash
codex mcp add causewalk -- causewalk mcp
```

Or in `~/.codex/config.toml`:

```toml
[mcp_servers.causewalk]
command = "causewalk"
args = ["mcp"]
```

### Other clients

Any MCP client that can launch a stdio server works: the command is `causewalk`, the argument is `mcp`.

## Which targets an agent can reach

An agent can only select targets you configured:

- `local`: this machine, through its active Docker context.
- Saved targets (`causewalk target add`, `causewalk target import docker-contexts`).
- Targets and environments of the workspace file given with `--config`, or of `causewalk.yaml` in the directory the server starts in. Unlike the CLI, the server **does not search parent directories**: the agent picks names, so a file planted further up must not be able to define them.

A name that is none of these is refused (`unknown target`), so an agent cannot point Causewalk at a host itself. SSH works as on the command line: ssh-agent or unencrypted keys, `~/.ssh/config`, and host keys verified against `known_hosts`. **An unknown host key is always refused** in MCP mode. Connect to a new host once with the CLI (`causewalk scan -t NAME --accept-new-host`, after checking the fingerprint) before an agent uses it.

## Tools

| Tool | What it returns | Connects |
|---|---|---|
| `list_targets` | Selectable targets (name, type, destination, source) and workspace environments | no |
| `scan_target` | Docker engine, host facts and every service with status, health and restart count | yes |
| `list_services` | Service list with status, health, restarts, finding count; filter by text or `problems_only` | yes |
| `inspect_service` | One service: state, configuration (secrets masked), networks, events, dependencies both ways, findings, last 20 log lines | yes |
| `get_logs` | Container log lines, or error-level journal entries of a host or systemd unit; `lines` (default 200, max 500), `grep` (RE2), `ignore_case` | yes |
| `diagnose` | Ranked root-cause candidates with evidence, impact and manual steps; findings they explain; problems with no visible cause; `min_severity` (default `warning`) | yes |
| `get_findings` | Findings in full, filtered by `service`, `min_severity`, `rule_id` | yes |
| `get_dependency_graph` | Services and edges (`from` depends on `to`) with source and confidence; `service`, `include_weak` | yes |
| `list_snapshots` | Saved snapshots | no |
| `compare_snapshots` | Semantic diff between two snapshots, or between a snapshot and a live scan of its targets | with one snapshot |

The scanning tools share these inputs:

- `targets`: names from `list_targets`; default `local`.
- `env`: a workspace environment; do not combine it with `targets`.
- `since`: how far back logs and events are read; default `30m`, maximum `168h`.
- `refresh`.

Results are reused for one minute per selection. An agent that calls `diagnose`, then `inspect_service`, then `get_logs` therefore scans once; `refresh: true` forces a new scan.

Outputs are JSON (structured content plus the same JSON as text). They use the field names of the report schema ([docs/output.md](output.md)); findings, edges, capability gaps and target errors are the same objects as in `diagnose -o json`. Raw observations other than the service's own (`inspect_service`) are not returned, to keep responses small.

Errors (unknown target, unreachable host, invalid input) come back as tool errors with a message the agent can act on, redacted like everything else.

## Example

> **You:** The shop backend returns 503 since this morning. What's wrong?
>
> **Agent:** calls `diagnose` → root cause: *Redis AOF corruption* on `shop-redis-1` (critical, confidence high, restart count 14). It explains *connections refused* on `shop-backend-1` and *upstream unreachable* on `shop-nginx-1`. It then calls `get_logs` with `service: shop-redis-1, grep: "AOF|append only"` and confirms the bad file format error. It proposes the suggested steps, starting with a backup of the data directory, for you to run.
