# Causewalk

**Stop guessing. Start diagnosing.**

An open-source infrastructure diagnostic engine for humans and AI agents.

`Agentless` · `Local-first` · `Read-only` · `AI-optional` · `Extensible`

> **Status: pre-alpha.** `scan`, `diagnose` and `rules` work against the local Docker host (any Docker context with a Unix socket) and against remote hosts over SSH (`-t <ssh-alias>`, nothing installed on the host). Run `causewalk` (or `causewalk tui`) in a terminal to browse services, logs and findings interactively, and `causewalk graph` (`-o tree|dot|mermaid`) to see who depends on whom. A `causewalk.yaml` groups targets into environments: `causewalk diagnose --env production` checks them all in parallel (see [docs/config.md](docs/config.md)). `causewalk snapshot create --name before` and later `causewalk diff before` show what a deploy changed: image, env, limits, JVM heap, ports, mounts, health, restarts. `causewalk mcp` lets AI agents (Claude Code, Codex …) diagnose through read-only tools (see [docs/mcp.md](docs/mcp.md)). With a monitoring login (password in the OS keyring) it also checks PostgreSQL containers for connection exhaustion, long queries, idle transactions, lock waits and replication lag (see [docs/postgres.md](docs/postgres.md)). Redis containers are checked for memory limits, failing persistence and failed logins without any setup (see [docs/redis.md](docs/redis.md)). PostgreSQL and Redis installed on a host, and HTTP health URLs, are declared with `causewalk service add` (see [docs/services.md](docs/services.md)). In a deploy pipeline, `causewalk verify --timeout 3m` waits for the stack to settle and fails the job if problems remain (see [docs/ci.md](docs/ci.md)). Plugins add checks for other technologies; they run only after `causewalk plugin trust` and reach targets only through Causewalk (see [docs/plugins.md](docs/plugins.md)). Rule repositories you clone add YAML rules, pinned by content (see [docs/rule-repos.md](docs/rule-repos.md)). Kubernetes clusters are read with your own kubectl (`get` and `logs` only): crash loops, image pulls, OOM kills, probes, scheduling and the pod logs, correlated along Services (see [docs/kubernetes.md](docs/kubernetes.md)). See [ROADMAP.md](ROADMAP.md).

---

Your backend returns `503`. The real problem is a Redis container in a restart loop because its AOF file is corrupted. Causewalk exists to tell you that in seconds instead of hours.

It connects to your laptop or your servers (over the Docker API and SSH, nothing to install on them), discovers the services, works out how they depend on each other, and runs a deterministic rule and correlation engine that separates **cause**, **symptom** and **impact**.

```text
$ causewalk diagnose
Likely root cause

CRITICAL · Redis AOF corruption   (confidence high)
  Service:   kfks-redis-1 (redis) · compose kfks · target local
  Impact:    kfks-redis-1 → kfks-backend-1 → kfks-nginx-1
  Evidence:
    [logs 6m ago] # Bad file format reading the append only file appendonly.aof.1.incr.aof …
    [state] container status restarting
    [state] container restart count 14
  Suggested steps (run manually, in order):
    1. Stop the automatic restarts first …
    2. Back up the whole Redis data directory (including appendonlydir/) before any repair.
    3. Check the AOF on the backup copy, not on the original.
       $ redis-check-aof appendonlydir/appendonly.aof.manifest
    4. Decide between truncating the damaged tail and restoring from an RDB snapshot …
  Verify:
    - Redis is running and its health check is healthy for at least 2 minutes.

Explained by other findings
  ERROR    kfks-backend-1 · Connections to a dependency refused ← Redis AOF corruption on kfks-redis-1
           why: kfks-backend-1 depends on kfks-redis-1 (compose_depends_on, high confidence …),
                and kfks-redis-1 showed problems 1m earlier
  ERROR    kfks-nginx-1 · nginx cannot reach its upstream ← … on kfks-backend-1
  …

1 root-cause candidate, 4 related findings, 0 unexplained findings across 4 services.
Findings are candidates based on the evidence shown; verify before acting.
```

Shortened from the test fixture in `internal/cli/testdata/diagnose.txt`. Output formats and exit codes: [docs/output.md](docs/output.md).

## One engine, three ways to use it

| Surface | Command | For |
|---|---|---|
| CLI | `causewalk scan`, `diagnose`, `diff` … | Terminals, scripts, CI/CD |
| TUI | `causewalk` | Interactive exploration |
| MCP | `causewalk mcp` | Claude, Codex and other agents |

## What it is not

Not a container manager (Portainer, Lazydocker), not a monitoring stack (Grafana, Prometheus, Netdata), not a log viewer (Dozzle). Causewalk is the diagnostic layer that works alongside them.

## Install

> No release has been published yet; these commands work from the first tagged release.

```bash
brew install causewalk/tap/causewalk                          # macOS, Linux
go install github.com/causewalk/causewalk/cmd/causewalk@latest # Go 1.26+
```

Or download an archive for Linux or macOS (amd64, arm64) from [GitHub Releases](https://github.com/causewalk/causewalk/releases) and check it against `checksums.txt`. macOS binaries are not notarized yet.

## Build from source

```bash
git clone https://github.com/causewalk/causewalk.git
cd causewalk
make build
./bin/causewalk version
```

Requires Go 1.26+.

## Documentation

The same pages, with a catalogue of every rule, form the documentation site: `make site` builds it into `site/public` (needs [Hugo](https://gohugo.io/)).


- [PRD.md](PRD.md): what we are building and why
- [ARCHITECTURE.md](ARCHITECTURE.md): how it is built
- [ROADMAP.md](ROADMAP.md): milestones
- [docs/getting-started.md](docs/getting-started.md): install, first diagnosis, servers over SSH
- [docs/config.md](docs/config.md): targets, `causewalk.yaml` workspaces and environments
- [docs/output.md](docs/output.md): text, JSON and Markdown output, exit codes
- [docs/mcp.md](docs/mcp.md): MCP server for AI agents: setup, tools, what is shared
- [docs/postgres.md](docs/postgres.md): PostgreSQL checks: monitoring role, keyring password, what is read
- [docs/redis.md](docs/redis.md): Redis checks: what is sent, passwords, ACL user
- [docs/ci.md](docs/ci.md): `causewalk verify` as a CI/CD gate, GitHub Actions example
- [docs/kubernetes.md](docs/kubernetes.md): Kubernetes clusters: kubectl, contexts, permissions, what is read
- [docs/services.md](docs/services.md): declared services: PostgreSQL/Redis on a host, HTTP health checks
- [docs/plugins.md](docs/plugins.md): external plugins: install, trust, write one with `pkg/sdk`
- [docs/rule-repos.md](docs/rule-repos.md): community rule repositories: add, update, write one
- [docs/rule-authoring.md](docs/rule-authoring.md): writing rules and Go detectors, with scenarios
- [docs/provider-authoring.md](docs/provider-authoring.md): writing a provider for a new technology
- [AGENTS.md](AGENTS.md): instructions for AI coding agents (and humans)
- [CONTRIBUTING.md](CONTRIBUTING.md): how to contribute
- [docs/releasing.md](docs/releasing.md): how a release is cut

## License

[Apache 2.0](LICENSE)
