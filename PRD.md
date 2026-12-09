# StackDoctor — Product Requirements Document

> **Stop guessing. Start diagnosing.**
> An open-source infrastructure diagnostic engine for humans and AI agents.

| | |
|---|---|
| Status | Draft v0.1 |
| Last updated | 2026-12-09 |
| Owner | Core maintainers |
| Related | [ARCHITECTURE.md](ARCHITECTURE.md) · [ROADMAP.md](ROADMAP.md) · [AGENTS.md](AGENTS.md) |

---

## 1. Problem

When a system breaks, the visible symptom is rarely the cause. A backend returns `503`; the real problem is a Redis container in a restart loop because its AOF file is corrupted. Engineers lose hours debugging the wrong layer because:

- Information is scattered across `docker ps`, `docker logs`, `journalctl`, `df`, `ss`, database views and config files, on several machines.
- Existing tools **show** state (Portainer, Lazydocker), **chart** metrics (Grafana, Netdata) or **display** logs (Dozzle). None of them **explain** what is wrong and **why**.
- Relationships between services (who depends on whom) live only in people's heads, compose files and env vars.
- AI agents can help, but today they rebuild context from scratch on every session: they guess SSH commands, read thousands of irrelevant log lines and have no safe, structured view of the infrastructure.

**The question StackDoctor answers:** *"Why is my system not working, and where is the actual source of the problem?"*

## 2. Product vision

StackDoctor connects to a developer machine or a server, **discovers** the infrastructure, **understands** the relationships between services, and **identifies the root cause** of failures — separating cause, symptom and impact.

It is:

| Principle | Meaning |
|---|---|
| **Local-first** | Runs on the user's machine. No account, no central server, no SaaS. |
| **Agentless** | Nothing is installed on targets. Uses the Docker API and SSH that already exist. |
| **AI-optional** | The diagnostic engine is deterministic (rules + correlation). AI agents are consumers via MCP, never a requirement. |
| **Read-only by default** | Diagnosis never changes the system. Remediation is *recommended*, not executed (MVP). |
| **Explainable** | Every finding carries evidence, a confidence level and the source of every inference. |
| **Extensible** | Providers and rules are pluggable; the community can add technologies without touching the core. |

### What StackDoctor is *not*

- Not a container manager (Portainer, Lazydocker).
- Not a monitoring / time-series platform (Grafana, Prometheus, Netdata).
- Not a log aggregator (Dozzle, Loki).
- Not an AI wrapper that ships logs to an LLM.

It is a **diagnostic layer** that sits next to these tools.

## 3. Target users & personas

| Persona | Context | Primary need |
|---|---|---|
| **Backend / full-stack developer** | Docker Compose stack on laptop | "Why won't my local stack come up?" |
| **DevOps / platform engineer** | Several VMs over SSH (test, staging, prod) | Fast triage during incidents across hosts |
| **Small team without SRE** | A few servers, Compose, a Postgres | A guided runbook they don't have |
| **CI/CD pipeline** | Post-deploy verification | Pass/fail gate with machine-readable output |
| **AI coding agent** (Claude, Codex, …) | Via MCP | Structured, safe, token-efficient infra context |

## 4. Usage surfaces

All three surfaces run on the **same core engine**. No feature may exist only in one surface's business logic.

| Surface | Invocation | Use |
|---|---|---|
| **CLI** | `stackdoctor scan`, `stackdoctor diagnose`, … | Scripts, CI/CD, quick checks |
| **TUI** | `stackdoctor` (no args) or `stackdoctor tui` | Interactive exploration |
| **MCP** | `stackdoctor mcp` (stdio) | Claude, Codex and other agents |

## 5. Core concepts

| Concept | Definition |
|---|---|
| **Workspace** | A project / whole infrastructure (e.g. `kfks`). Defined by `stackdoctor.yaml`. |
| **Environment** | A named group of targets inside a workspace (`development`, `test`, `production`). |
| **Target** | A physical server, VM or Docker host StackDoctor connects to. |
| **Service** | A component: PostgreSQL, Redis, backend, Nginx… May be a container, a systemd unit or a native endpoint. |
| **Provider** | A pluggable module that discovers, collects and diagnoses one technology (Docker, Linux, Postgres…). |
| **Observation** | Normalized data collected about a target or service at a point in time. |
| **Finding** | A detected problem with severity, confidence, evidence and recommendations. |
| **Dependency edge** | A directed relationship between services, with **source** and **confidence**. |
| **Snapshot** | A persisted, redacted capture of observations used for diffing. |

## 6. Functional requirements

Priority: **P0** = v0.1, **P1** = v0.2, **P2** = v0.3, **P3** = later. See [ROADMAP.md](ROADMAP.md).

### 6.1 Connections

| ID | Requirement | Pri |
|---|---|---|
| CON-1 | Auto-detect the active local Docker context (Linux socket, Docker Desktop, Colima, OrbStack) with zero config. | P0 |
| CON-2 | Connect to remote hosts over SSH using existing keys, `ssh-agent` and `~/.ssh/config` aliases. No password storage for SSH. | P0 |
| CON-3 | Verify SSH host keys against `known_hosts`; refuse unknown hosts unless the user explicitly accepts. | P0 |
| CON-4 | Reach the remote Docker daemon over the SSH connection (no TCP exposure of the daemon). | P0 |
| CON-5 | Import Docker contexts (`stackdoctor target import docker-contexts`) including SSH and TLS contexts. | P1 |
| CON-6 | Native service connections (Postgres, Redis, HTTP) with credentials from OS keyring or interactive prompt. | P2 |
| CON-7 | SSH tunnelling to native services that are not directly reachable. | P2 |
| CON-8 | Clearly report missing permissions (e.g. user not in `docker` group, no `journalctl` access) as a *capability gap*, not a failure. | P0 |

### 6.2 Discovery

| ID | Requirement | Pri |
|---|---|---|
| DIS-1 | List containers with name, image, state, health, restart count, exit code, ports, networks, volumes, labels. | P0 |
| DIS-2 | Group containers by Compose project/service using `com.docker.compose.*` labels. | P0 |
| DIS-3 | Classify service type from image name (postgres, redis, nginx, kafka, rabbitmq, mongo, harbor…). | P0 |
| DIS-4 | Honour optional `stackdoctor.*` labels (`type`, `health-path`, `depends-on`) for custom images. | P0 |
| DIS-5 | Collect recent container logs (bounded by lines and time window). | P0 |
| DIS-6 | Collect container events (die, oom, health_status) for a time window. | P0 |
| DIS-7 | Linux host facts: CPU, memory, load, disk, inodes, listening ports, systemd units, journal errors. | P1 |
| DIS-8 | CPU / memory usage per container. | P1 |

### 6.3 Dependency graph

| ID | Requirement | Pri |
|---|---|---|
| GRA-1 | Build a directed service graph from Compose `depends_on` and `stackdoctor.depends-on` labels. | P0 (internal) |
| GRA-2 | Infer edges from env vars containing connection strings/hosts (e.g. `SPRING_DATASOURCE_URL`, `REDIS_HOST`). | P1 |
| GRA-3 | Infer edges from Nginx `upstream` / `proxy_pass`. | P1 |
| GRA-4 | Optional weak edges from shared Docker networks; observed edges from active TCP connections. | P1 |
| GRA-5 | Every edge stores `source` and `confidence` (declared / inferred / observed / weak). | P0 |
| GRA-6 | Expose graph via CLI (`graph` command, text + DOT + JSON), TUI and MCP. | P1 |

### 6.4 Diagnostics

| ID | Requirement | Pri |
|---|---|---|
| DIA-1 | Declarative YAML rules for log/state pattern matching. | P0 |
| DIA-2 | Go-coded detectors for logic that YAML cannot express. | P0 |
| DIA-3 | 10–15 built-in rules in v0.1 (see ROADMAP). | P0 |
| DIA-4 | Correlation engine: link findings across services using the dependency graph and time windows, producing **root cause candidates** and an **impact chain**. | P0 (basic) / P1 (full) |
| DIA-5 | Each finding has: id, rule id, severity, confidence, affected services, evidence (with source & timestamp), recommendation steps, verification steps. | P0 |
| DIA-6 | Never claim certainty: findings are *candidates* ranked by confidence. | P0 |
| DIA-7 | Report what could **not** be checked (missing permissions, timeouts). | P0 |

### 6.5 Snapshot & diff

| ID | Requirement | Pri |
|---|---|---|
| SNP-1 | `snapshot create --name` persists a redacted snapshot locally. | P1 |
| SNP-2 | `diff A B` shows semantic changes: image tags, env/config, resource limits, health, restart counts, ports, mounts. | P1 |
| SNP-3 | `verify --timeout` waits until services are healthy or fails with findings (CI gate). | P2 |

### 6.6 Output & reporting

| ID | Requirement | Pri |
|---|---|---|
| OUT-1 | Human-readable terminal output (colour, degrades gracefully without TTY). | P0 |
| OUT-2 | `--output json` with a versioned, documented schema. | P0 |
| OUT-3 | Markdown report (`--output markdown`) for tickets/PRs. | P2 |
| OUT-4 | Stable exit codes for CI (0 ok, 1 findings ≥ threshold, 2 usage error, 3 connection error). | P0 |

### 6.7 MCP server

| ID | Requirement | Pri |
|---|---|---|
| MCP-1 | `stackdoctor mcp` exposes a stdio MCP server. | P2 |
| MCP-2 | Tools: `list_targets`, `scan_target`, `list_services`, `inspect_service`, `get_logs`, `diagnose`, `get_dependency_graph`, `get_findings`, `compare_snapshots`. | P2 |
| MCP-3 | No arbitrary command execution tool. Ever. | P2 |
| MCP-4 | All output redacted; log output bounded and filterable to save tokens. | P2 |
| MCP-5 | Document clearly that data returned to an agent may be sent to the model provider. | P2 |

### 6.8 Workspace & configuration

| ID | Requirement | Pri |
|---|---|---|
| CFG-1 | Works with zero config against local Docker. | P0 |
| CFG-2 | `stackdoctor target add <name> --ssh <alias|user@host>` stores targets in user config. | P0 |
| CFG-3 | `stackdoctor.yaml` workspace file with environments, targets, services, settings. | P1 |
| CFG-4 | `--env <name>` scans all targets of an environment in parallel with bounded concurrency. | P1 |
| CFG-5 | Credentials referenced as `keyring://<name>`; never stored in plain text. | P2 |

## 7. Non-functional requirements

| Area | Requirement |
|---|---|
| **Install** | Single static binary. `brew install stackdoctor`, `go install`, GitHub releases (linux/darwin/windows, amd64/arm64). |
| **Performance** | `scan` of a 20-container local host < 3 s. Remote SSH target < 10 s on a normal link. |
| **Safety** | Read-only operations only. Remote commands come from a fixed allowlist. |
| **Privacy** | No telemetry by default. Secrets redacted by default in all outputs and snapshots. |
| **Resilience** | Partial failure is normal: one unreachable target or denied command never aborts the run. |
| **Portability** | Targets: any modern Linux with POSIX shell. Busybox/Alpine tolerated with degraded data. |
| **Determinism** | Same input observations → same findings. Required for testing and trust. |
| **License** | Apache 2.0. |

## 8. Security requirements

| Topic | Policy |
|---|---|
| Default access | Read-only behaviour |
| Restart / stop / delete | Not available in MVP |
| SSH auth | Existing keys and agent only |
| SSH host verification | `known_hosts` enforced |
| Password storage | OS keyring only |
| Secret masking | On by default (env vars, connection strings, tokens in logs) |
| Telemetry | Off by default |
| Cloud dependency | None |
| Arbitrary shell via MCP | Not supported |
| Reports & snapshots | Stored locally, redacted |

**Docker socket caveat:** access to the Docker socket is effectively root on most installations. StackDoctor behaving read-only does not make the socket read-only. Docs must say so and we should support restricted Docker API proxies (e.g. a socket proxy allowing only `GET`) for hardened environments.

## 9. Key user stories

1. *As a developer*, I run `stackdoctor scan` in any directory and immediately see my containers, grouped by Compose project, with unhealthy ones highlighted.
2. *As an engineer on call*, I run `stackdoctor diagnose -t production` and get: **CRITICAL · Redis AOF corruption**, evidence lines from Redis and backend logs, the impact chain `redis → backend → 503`, and safe recovery steps — in under 15 seconds.
3. *As a release engineer*, I snapshot before and after deploy and `diff` shows that the JVM heap limit halved and the Redis timeout dropped from 5000 ms to 1000 ms.
4. *As a CI pipeline*, I run `stackdoctor verify --timeout 180s --output json` and fail the job if any critical finding exists.
5. *As an AI agent*, I call `diagnose` and `get_dependency_graph` through MCP and explain the root cause without composing a single shell command.

## 10. Success metrics

| Metric | Target (6 months after v0.1) |
|---|---|
| Time-to-first-result (install → first `scan`) | < 2 minutes |
| Built-in rules | ≥ 50 |
| Rule precision on `testdata/` scenarios | ≥ 95% (no false criticals) |
| Reproducible failure scenarios in `testdata/` | ≥ 30 |
| External contributors with merged rules/providers | ≥ 10 |
| GitHub stars | community signal, not a goal |

## 11. Out of scope (for now)

- Any write/remediation action (restart, repair, delete).
- Continuous monitoring, alerting, long-term metric storage.
- Hosted/SaaS edition, accounts, multi-user server.
- Kubernetes (planned for v0.4).
- Windows targets (community provider later).

## 12. Open questions

1. **Name availability** — check GitHub org, Homebrew formula, domain, trademark for "StackDoctor".
2. Remote Docker access strategy: SSH stream-local forwarding to `/var/run/docker.sock` vs. running `docker` CLI over SSH. (Proposal in ARCHITECTURE.md: forwarding first, CLI fallback.)
3. Rule DSL scope: how far YAML goes before a Go detector is required.
4. Where workspace state lives: `./.stackdoctor/` per project vs. `$XDG_DATA_HOME/stackdoctor/`.
5. Opt-in "auto-fix" mode in a far future release — if ever — and how it would be gated.
6. Rule registry format and trust model (signing?) for community rules.
