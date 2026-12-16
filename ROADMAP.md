# Causewalk — Roadmap

| | |
|---|---|
| Status | Draft v0.1 |
| Last updated | 2026-12-09 |
| Related | [PRD.md](PRD.md) · [ARCHITECTURE.md](ARCHITECTURE.md) · [AGENTS.md](AGENTS.md) |

The full vision is long-term. Each release ships something usable on its own. A milestone is **done** only when its acceptance criteria pass in CI and the docs are updated.

```
v0.0 Pre-flight ─► v0.1 Foundation ─► v0.2 Experience ─► v0.3 Agent Ready ─► v0.4 Ecosystem
   setup            scan + diagnose     TUI, graph,         MCP, Postgres,       SDK, registry,
                    local + SSH         snapshot/diff        Redis, verify        Kubernetes
```

Progress: **28 / 31 milestones**

---

## v0.0 — Pre-flight

Goal: a repository an agent or contributor can work in productively from day one.

- [ ] **M0.1 Name & identity check** — GitHub org/repo, Homebrew formula name, domain, trademark search for "Causewalk". Decide before first public push.
  - Renamed from "StackDoctor" (2026-12-10): the `stackdoctor` GitHub account was taken, `.com`/`.io` were registered, and several unrelated diagnostic repos used the name. `causewalk`: GitHub account free, one unrelated small repo, Homebrew name free, `.dev`/`.io`/`.sh` without DNS records. Module path is now `github.com/causewalk/causewalk`. **Awaiting:** trademark search (USPTO, EUIPO, TÜRKPATENT) by the maintainer.
- [x] **M0.2 Repo skeleton** — `go.mod`, layout from ARCHITECTURE §12, `Makefile` (`build`, `test`, `lint`, `e2e`), `.golangci.yml`, Apache-2.0 `LICENSE`, `README.md`, `CONTRIBUTING.md`.
- [x] **M0.3 CI** — GitHub Actions: `go test ./...`, `golangci-lint`, rule schema validation, scenario tests; matrix linux/macos.
  - Workflow ready in `.github/workflows/ci.yml` (SHA-pinned actions; test on ubuntu+macos, lint, gofmt/tidy, e2e on Linux); first run on GitHub (`causewalk/causewalk`, 2026-12-10) green on all jobs.
- [x] **M0.4 Core model & JSON schema** — `internal/model` types and `schema_version: 1`.

**Exit criteria:** `make build test lint` green on an empty-but-wired skeleton; `causewalk version` works.

---

## v0.1 — Foundation

Goal: `causewalk diagnose` finds the Redis-AOF-style root cause on a local or SSH-reachable Docker host.

- [x] **M1.1 Local Docker discovery** — auto-detect active Docker context (Linux socket, Docker Desktop, Colima, OrbStack).
  *AC:* `causewalk scan` lists containers with state, health, restarts, exit code, ports on all four setups with zero config.
  *Verified 2026-12-09* on a real Linux Docker 29.5 daemon (40 containers, 9 Compose projects, reached through an SSH-forwarded socket). Zero-config context detection for Docker Desktop / Colima / OrbStack is covered by unit tests only; re-check on a Mac with Docker running.
- [x] **M1.2 Docker Compose discovery** — group by `com.docker.compose.project/service`; classify service type from image; honour `causewalk.*` labels.
  *AC:* scan output grouped per project; type table covers postgres, redis, nginx, kafka, rabbitmq, mongo, harbor, mysql.
  *Verified 2026-12-09* on the same server; the real data led to typing Harbor's bundled postgres/redis/nginx/registry by technology, recognising Prometheus exporters, Loki, Alertmanager and Debezium, hiding stale health of stopped containers and showing only published ports.
- [x] **M1.3 Remote SSH connection** — `target add --ssh`, `~/.ssh/config` aliases, agent auth, `known_hosts` enforcement, remote Docker via socket forwarding with CLI fallback.
  *AC:* `scan -t <alias>` works against a test VM with nothing installed on it; unknown host key is refused with fingerprint shown.
  *Done 2026-12-09:* `-t` (alias, user@host, saved target), `target add|list|remove`, ProxyJump, agent + key auth (encrypted keys → `ssh-add` hint), known_hosts with `--accept-new-host`, socket forwarding with `docker system dial-stdio` fallback, `DOCKER_HOST=ssh://` contexts. Verified on a real Linux host with nothing installed: `scan -t user@host` listed all 40 containers via socket forwarding; with an empty known_hosts the host was refused with its SHA256 fingerprint (exit 3).
- [x] **M1.4 Container log & event collection** — bounded by lines and time window; events (die, oom, health_status).
  *Verified 2026-12-09* on the real server: logs from 40 containers (3699 lines in 2 h, no gaps). Events revealed that dockerd's 256-event replay buffer is flooded by healthcheck `exec_*` events (248 in the buffer, all exec), so a 2 h window is really a few minutes; observations now report their actual coverage. Restart/OOM history must come from container state, not events.
- [x] **M1.5 Rule engine** — YAML loader + validator, matchers listed in ARCHITECTURE §7.1, Go detector interface, `causewalk rules list|validate`.
  *Done 2026-12-09:* strict parser with file/line errors, logs/state/events matchers, `any` as corroboration, Go `Detector` interface, `rules list|show|validate`, scenario harness enforcing positive + negative cases. First rule `redis.aof-corruption` shipped (counts toward M1.7).
- [x] **M1.6 Basic correlation** — dependency edges from compose `depends_on` + `causewalk.depends-on` (internal only), root-cause vs. symptom ranking, impact chain in report.
  *AC:* Redis-AOF scenario reports Redis as root cause and backend 503 as impact.
  *Done 2026-12-09:* `testdata/scenarios/correlation/redis-aof-chain` and the CLI test report `redis.aof-corruption` as the only root cause with impact `redis → backend → nginx`. `causewalk diagnose` (text/json, `--min-severity`, `--fail-on`) ships with it. Rules so far: `redis.aof-corruption`, `docker.restart-loop`, `docker.unhealthy`, `app.connection-refused` (4/15 of M1.7).
  *Real server 2026-12-09:* `diagnose` found a MongoDB container unhealthy for 67755 checks because its probe still calls the `mongo` shell removed in MongoDB 6; added `docker.healthcheck-broken` and the `state.probe_output` matcher (not in the original M1.7 list).
- [x] **M1.7 Built-in rules (10–15)** — initial set:

  | Rule ID | Detects |
  |---|---|
  | `docker.restart-loop` | restart count rising / status restarting |
  | `docker.oom-killed` | `OOMKilled=true` or exit 137 with OOM event |
  | `docker.unhealthy` | health status unhealthy, with last probe output |
  | `docker.exit-nonzero` | exited with non-zero code (not 0/143 on stop) |
  | `docker.port-conflict` | "port is already allocated" / bind address in use |
  | `docker.dependency-not-running` | dependency declared but not running |
  | `redis.aof-corruption` | bad AOF format |
  | `redis.rdb-load-failure` | RDB load errors |
  | `postgres.startup-failure` | data dir / permission / version mismatch on start |
  | `postgres.too-many-connections` | "too many clients already" in logs |
  | `nginx.upstream-unavailable` | 502/504, "connect() failed … upstream" |
  | `app.connection-refused` | generic "Connection refused" to a known service host |
  | `app.dns-resolution-failure` | "UnknownHostException", "no such host", "Name or service not known" |
  | `spring.bean-creation-failure` | `BeanCreationException` / `APPLICATION FAILED TO START` |
  | `spring.flyway-failure` | Flyway migration validate/migrate errors |

  *AC:* each rule has ≥ 1 positive and ≥ 1 negative scenario in `testdata/scenarios/`.
  *Done 2026-12-09:* all 15 listed plus `docker.healthcheck-broken` (found on a real server). 15 YAML rules + 1 Go detector (`docker.dependency-not-running`), 60+ scenarios incl. 5 correlation cases; the test fails if any rule or detector lacks a positive or a negative case. DSL additions: `state.error`, `state.probe_output`, `in`/`not_in`, `exclude_service_type`.
- [x] **M1.8 Reports** — terminal (colour, no-TTY safe) and `-o json` with documented schema; exit codes; capability gaps section.
  *Done 2026-12-09:* `--color auto|always|never` with `NO_COLOR`/`TERM=dumb`/`FORCE_COLOR`, columns aligned by visible width; JSON Schema generated from `internal/model` into `docs/schema/report.schema.json` with a drift test and the golden report validated against it; exit codes in `--help` and [docs/output.md](docs/output.md); "Not checked" section merges identical gaps; golden text outputs for scan and diagnose.
- [x] **M1.9 Secret redaction** — env, DSNs, log patterns; redaction corpus test across all output formats.
  *Done 2026-12-09:* corpus grown from 16 to 45 cases (CLI flags, quoted values, connection strings, HTTP headers, 10 more token formats); multi-line PEM keys in logs; second pass over finding text; CLI errors redacted. `TestNoSecretInAnyOutput` checks every corpus secret against scan/diagnose in text, colour and JSON, stdout and stderr; a mutation check (redaction disabled) makes it fail.
- [x] **M1.10 Release pipeline** — GoReleaser, GitHub Releases, Homebrew tap, `go install`.
  - `.goreleaser.yaml` + `.github/workflows/release.yml` (on `v*` tag: linux/darwin × amd64/arm64 archives, checksums, changelog, cask in `causewalk/homebrew-tap`); `goreleaser check` and a local snapshot build pass. `causewalk version` falls back to module/VCS build info for `go install`. *Done 2026-12-15:* v0.1.0-rc.1 (prerelease, tap untouched), then v0.1.1–v0.1.3 published with the cask written to the tap; `brew install causewalk/tap/causewalk` and `go install …@v0.1.0-rc.1` checked on the maintainer's Mac. v0.1.0 shared its commit with the rc and GoReleaser re-released the rc (fixed: `GORELEASER_CURRENT_TAG` from the pushed tag); it has no release. macOS binaries are not notarized yet (cask clears quarantine).

**Exit criteria:** fresh macOS machine → `brew install` → `causewalk diagnose` on a broken compose stack (`testdata/compose/redis-aof`) shows the correct root cause in < 2 minutes total.

---

## v0.2 — Experience

Goal: interactive exploration, multi-host workspaces and change awareness.

- [x] **M2.1 Bubble Tea TUI** — workspace tree, service detail, logs, findings, keyboard help (`↑↓ Enter D S`).
  *Done 2026-12-09:* `causewalk tui` and bare `causewalk` on a terminal; tree with severity markers and live preview, service detail, logs (container output or journal), diagnosis screen, help; `↑↓ Enter l D S Esc r ? q`; async, cancellable loads; rendered through `internal/report` so redaction and wording match `diagnose`. Checked in a real terminal against a 40-container SSH host.
- [x] **M2.2 Dependency graph (full)** — env-var/DSN inference, Nginx upstream, shared networks (low), observed TCP; `causewalk graph -o text|json|dot|mermaid`; every edge shows source & confidence.
  *Done 2026-12-09:* `graph.Infer` adds env-var/DSN references (values never stored), Nginx upstream/proxy_pass via the GET archive endpoint, observed TCP from `/proc/<pid>/net/tcp` (PIDs verified by cgroup), weak shared-network edges behind `--weak`; `causewalk graph -o text|json|dot|mermaid [--evidence]`; TUI dependency map (`m`); diagnosis uses the richer graph. Verified over SSH on a 40-container host: Harbor's Nginx upstreams, env and observed edges found; host-network containers are skipped for observed TCP (they showed the host's sockets).
- [x] **M2.3 Multi-target workspace** — `causewalk.yaml` with environments, `--env`, parallel scans with bounded concurrency, partial-failure reporting.
  *Done 2026-12-10, checked on a real host (one reachable SSH target, one timing out, local Docker down: report completed with a per-target summary):* `causewalk.yaml` (workspace, settings.timeout/concurrency, environments → targets as definitions or names), found upwards from CWD or `--config`, read only on `--env`/`-t`; `--env`/`-e` on scan, diagnose, graph, tui; `target list` shows environments; errors with file:line; bounded parallel scan tested; per-target summary and `workspace`/`environment` in reports; docs/config.md.
- [x] **M2.4 Snapshot & diff** — `snapshot create|list|show|delete`, semantic `diff` (image, env, limits incl. JVM heap, ports, mounts, health, restarts).
  *Done 2026-12-10:* `snapshot create|list|show|delete` (redacted diagnose report without logs/events/journal, gzip JSON under the data dir, 0600), `container.config` observation (image + image ID, cmd, env, memory/CPU/pids limits, JVM heap, mounts, healthcheck) collected only for snapshots; pure `snapshot.Compare`; `diff A [B]` (one snapshot = compare with a live scan) in text, JSON and Markdown, `--exit-code`; findings and edges new/resolved; redaction corpus covers snapshot files and diff output. Real-host run found two bugs, fixed: the live rescan reconnected as the local user (snapshots now store target connection specs), and an unreachable side listed every service as removed (now `unscanned`, not compared). Re-verified over SSH on the real host: 41 services snapshotted (~30 KiB), immediate `diff` reports no changes.
- [x] **M2.5 Linux host diagnostics** — CPU, memory pressure, disk/inode full, failed systemd units, journal errors, listening ports.
  *Done 2026-12-09:* linux provider over local exec and SSH (11 allowlisted read-only commands), `host.facts`/`host.journal` observations, host section in `scan`, detectors `linux.disk-full`, `inode-exhaustion`, `memory-pressure`, `cpu-saturation`, `unit-failed`, `kernel-oom-kill`, `filesystem-error` with scenarios; gaps for missing systemd/ss/PSI and partial journal access. Verified over SSH on a real Ubuntu 24.04 Docker host: pseudo filesystems filtered, no false positives, 40 containers + host within the 10 s target timeout.
- [x] **M2.6 Full correlation** — time-window linking, confidence propagation, explainable link reasons.
  *Done 2026-12-10:*
  - **Structured links.** Each `caused_by` link is now a `links[]` entry: kind `same_service` | `dependency` | `host`, confidence, edge, `lag_seconds`, and a reason that names the factor limiting its confidence.
  - **Time window.** A cause may not start more than 60 s after its effect. A cause seen only in logs that had stopped more than 10 min before the effect began counts as recovered and is not linked. Missing timestamps cap a link at medium.
  - **Confidence propagation.** Link confidence = min(cause finding, edge, timing). Chain confidence is the weakest link on the strongest path. Root causes are ranked by confidence-weighted impact, and `diagnose` shows the weakest link next to the impact chain.
  - **Host links.** A host problem with timestamps (kernel or filesystem errors, OOM kills) explains otherwise-unexplained findings on the same target that began within 10 min after it.
  - **Edges.** The strongest edge per service pair is used.
  - **Tests.** Scenarios `correlation/host-filesystem-error` and `correlation/dependency-recovered` were added.
  - **Real-host check.** On the SSH host (41 services) the output was correct: a same-service link (high), two root causes, no false links. That host had no failing dependency chain and no host-level errors, so dependency and host links are verified by the scenarios only.
- [x] **M2.7 Docker context import** — `target import docker-contexts`, `--context`.
  *Done 2026-12-10:*
  - **Import command.** `target import docker-contexts [--dry-run]` reads the docker CLI's context metadata. `unix://` contexts are saved as `docker-context` targets, `ssh://` contexts as `ssh` targets (known_hosts verified), and `tcp`/`npipe` contexts are skipped with a reason.
  - **Safety.** Existing targets are never overwritten, and names are sanitized.
  - **`--context`.** The flag already existed since M1.1. An `ssh://` context is now scanned over SSH whether it comes from `--context`, a saved target or a workspace `context:` entry; before this, the latter two failed. It is named after the context.
  - **Other.** `target list` shows each context's endpoint. The stale "SSH targets arrive in M1.3" error was replaced.
  - **Real-host check.** On a Mac with Docker Desktop, the import saved `desktop-linux` (unix) and an `ssh://` context. `diagnose --context` and `-t` on the ssh context scanned the remote host (41 services) under the context's name.

**Exit criteria:** a 3-target workspace scanned with `--env test` in parallel; TUI navigates it; `diff before after` shows the PRD §9 story-3 changes.
*Met 2026-12-10.* Real run on a workspace with three targets: an SSH host, the same host through an ssh Docker context, and Docker Desktop on macOS. `snapshot create --env test` scanned all three (87 services). The TUI opened the environment. `diff before after` showed `jvm.max_heap 2 GiB → 1 GiB (halved)` and `env.REDIS_TIMEOUT 5000 → 1000` on the redeployed container and nothing else. Tests: `TestV02ExitCriteria` (cli: `diagnose`/`tui`/`snapshot create --env test` on 3 targets, `diff before after` shows heap halved and Redis timeout 5000 → 1000 per target), `tui.TestNavigateWorkspaceEnvironment` (cursor reaches every target, failed target marked), `TestScanBoundedConcurrency` (parallel). Multi-target diffs now name services as `name (target)` in the findings and dependency sections.

---

## v0.3 — Agent Ready

Goal: AI agents use Causewalk safely and efficiently; databases are first-class.

- [x] **M3.1 MCP server** — `causewalk mcp` (stdio), tools: `list_targets`, `scan_target`, `list_services`, `inspect_service`, `get_logs`, `diagnose`, `get_dependency_graph`, `get_findings`, `compare_snapshots`. No arbitrary exec. Docs for Claude Code / Codex setup and the data-sharing notice.
  - `causewalk mcp` with the nine tools plus `list_snapshots`; agents can only select configured targets (no ad-hoc SSH, no parent-directory workspace, unknown host keys refused); results reused for 1 min per selection; logs capped at 200/500 lines with `grep`; MCP responses added to the redaction corpus test. Docs: [docs/mcp.md](docs/mcp.md). Verified 2026-12-10 with Claude Code against the test server: the agent picked the saved target, ran `diagnose`, cited health-check output and container state as evidence, and left fixes to the user.
- [ ] **M3.2 PostgreSQL provider** — connection via keyring creds, SSH tunnel; locks, long-running queries, idle-in-transaction, connection exhaustion, replication lag.
  - `postgres` provider as an *Enricher* over the PostgreSQL containers docker finds: logs in with a configured role (`postgres:` entries on a target, password only as `keyring://NAME`, `causewalk secret set|delete`), through the target's dialer (SSH `direct-tcpip`; published port, then container IP), in a read-only, time-limited session running fixed `SELECT`s. `postgres.status` observation; Go detectors `connections-near-limit`, `long-running-query`, `idle-in-transaction`, `lock-wait`, `replication-lag` with positive and negative scenarios; provider tested against an in-process protocol fake (pgx). SQL `PASSWORD '…'` redaction; `postgres.status` kept out of snapshots. Container `POSTGRES_PASSWORD` deliberately not used (ADR-009). Docs: [docs/postgres.md](docs/postgres.md). **Deferred:** check against a real PostgreSQL (monitoring role + keyring login) postponed by the maintainer (2026-12-10); the milestone stays open until it passes.
- [x] **M3.3 Redis provider** — `INFO`, memory limit/evictions, persistence status, auth failures.
  - `redis` provider (Enricher over docker's `redis`/`valkey` containers) with an own read-only RESP2 client sending only `AUTH`/`INFO`/`ACL LOG 32` (ADR-010); no-password by default, `redis:` entries with `keyring://` passwords and ACL users otherwise. `redis.status` observation; detectors `maxmemory-reached`, `persistence-failing`, `auth-failures` and the log rule `app.redis-auth-failed`, each with positive and negative scenarios; provider tested against an in-process RESP fake. Shared endpoint helpers moved to `discovery` (postgres uses them too). Docs: [docs/redis.md](docs/redis.md). Verified 2026-12-10 on the test server over SSH: an unauthenticated Redis 7.2 was read (memory, persistence, empty ACL LOG auth entries) and two password-protected ones were reported as gaps. That run found and fixed two bugs: SSH `direct-tcpip` channels reject deadlines (now emulated in `connection`), and a gap text was garbled by redaction (gap texts are now checked against it).
- [x] **M3.4 Native services** — `service add --type postgres|redis|http`, HTTP health checks.
  - Declared services (kind `endpoint`) on saved targets, `local` or `causewalk.yaml`; provider `endpoint` checks TCP or one unauthenticated GET through the target connection; postgres/redis measure declared servers at their address. Detectors `endpoint.unreachable`, `endpoint.http-unhealthy`. Verified 2026-12-11 on the test server over SSH: a closed port was reported as unreachable, and an HTTPS health URL behind the host's nginx was caught answering 502 Bad Gateway. That run normalised SSH dial errors (`ssh: rejected: connect failed ("Connection refused")`) and added proxy-specific advice for 502/504.
- [x] **M3.5 CI/CD verification** — `causewalk verify --timeout`, `--fail-on`, GitHub Actions example.
  - `engine.Verify` diagnoses in rounds until no container is created/restarting/health starting and no finding ≥ `--fail-on` (default `error`), or the timeout; progress on stderr, last report on stdout (`-o json`); `--since` defaults to 5m. Example workflow in docs/ci.md. Verified against the test server: default gate failed at the 30s timeout on a persistent HTTP 502 (exit 1) after waiting out a created container; `--fail-on critical` passed in round 2 (exit 0).
- [x] **M3.6 Markdown reports** — `-o markdown` for diagnose and diff.
  - `diagnose -o markdown` and `verify -o markdown` (`report.DiagnoseMarkdown`): header, summary, root causes with evidence in code blocks and steps with `sh` blocks, explained findings as a table with `why` in `<details>`, target errors, merged gaps; absolute times; `--min-severity` applies. `diff -o markdown` existed and now uses the same escaping (it only escaped `|`). Target text is escaped or fenced so it cannot inject HTML or links; golden `internal/cli/testdata/diagnose.md`, redaction corpus run, unit tests for escaping. docs/output.md, GitHub job summary step in docs/ci.md. Checked: a Markdown diagnosis of the test server renders correctly in the GitHub preview (tables, evidence blocks, collapsed links, commands).

**Exit criteria:** Claude Code connected via MCP answers "why does backend return 503 in production?" correctly using only Causewalk tools on the Redis-AOF scenario. **Awaiting (deferred by the maintainer):** the agent run. `TestServeAOFStack` (`internal/cli/agentcheck_test.go`) serves the incident as a fake daemon for it; `causewalk diagnose --env production` against it finds the root cause, and the MCP server connects with all tools.

---

## v0.4 — Ecosystem

Goal: others can extend Causewalk without forking it.

- [x] **M4.1 External provider SDK** — stable `pkg/sdk`, JSON-RPC stdio plugin protocol, brokered connection access.
  - Protocol v1 (ARCHITECTURE §15): one process per plugin per target, JSON-RPC 2.0 line-delimited on stdio; `initialize` / `enrich` / `shutdown`, plugin → host `host.run` (allowlisted CommandIDs declared in `plugin.yaml`) and `host.dial`/`send`/`recv`/`close` (declared ports of the target's services, address chosen by the host, ≤ 8 streams). Plugins enrich (no service discovery in v1). Findings are `plugin.finding` observations validated by the pure `plugin.findings` detector (namespace, known service, enums, evidence), so diagnostics stay pure and scenarios replay them.
  - Trust: `causewalk plugin list|trust|untrust`; trust shows the declared capabilities and records the SHA-256 of `plugin.yaml` and the executable without running it; digests re-checked before every start; group/world-writable or symlinked files refused; untrusted/changed plugins show as gaps, also in MCP. Input to plugins is redacted (labels, observations, multi-line logs); spawning lives in `internal/connection`.
  - `pkg/sdk` (`Serve`, `Host.Run`, `Host.Dial` → `net.Conn`, `FindingObservation`, `Peer`), `examples/plugins/memcached` (stats over `host.dial`: connection limit, near limit, evictions). Tests build both the example and a rogue plugin and run them through the host (refusals, namespace, redaction of input), scenarios for `plugin.findings`, CLI trust flow. docs/plugins.md. Checked on the test server: before trust the plugin did not run and the report named why (`test-srv/memcached plugin: … not trusted`); `plugin trust` showed the capabilities and digests; after trust it ran with no gap (no memcached there).
- [x] **M4.2 Community rule registry** — git-based, pinned, `causewalk rules add <repo>`; trust/signing model decided.
  - Decided: Causewalk never fetches (the user clones; no new network destination) and trust is a content digest plus review; signatures are a `TODO(design)` (ARCHITECTURE §15). `causewalk rules add PATH [--name]` validates `rules/**/*.yaml`, shows the rules and every command their steps show, asks, and records path, git commit (read from `.git`), repository digest and per-rule digests. Each file is hashed and parsed from the same bytes. A changed, missing or invalid repository is not loaded and is a gap on every diagnosed target (CLI and MCP); `rules trust NAME` shows added/changed/removed rules. IDs used by built-in rules or another repository are refused. Findings carry `origin` (`community:NAME`, also `plugin:NAME`), shown in text, Markdown, JSON and `rules list`.
  - Tests: `internal/rulerepo` (digest, git commit from packed refs, symlinks, size, duplicates, changes), CLI lifecycle (add → diagnose with origin → change → not loaded with gap → trust → remove, clashes). docs/rule-repos.md. Checked on the test server: a one-rule repository was added after review; its info findings were counted ("38 findings below warning not shown"); after editing the rule the repository was not loaded and the report named why under "Not checked"; `rules trust` showed `changed: demo.container-running` and trusted it again.
- [ ] **M4.3 Kubernetes integration** — pods, deployments, events, CrashLoopBackOff, image pull errors, probes.
  - Decided: read with the user's kubectl (allowlisted `kubectl get` / `kubectl logs`, explicit `--context`; ADR-011), no client-go. A target with `kubernetes: {context, namespaces}` (`causewalk target add NAME --kube-context CTX [--namespace NS]… [--ssh HOST]`) runs only the `kubernetes` provider. Workloads (Deployment, StatefulSet, DaemonSet, Job, bare Pod) are services of kind `workload`; `k8s.workload` holds replicas, conditions, pods, container states and the window's events; pod logs are `container.logs`, so the container log rules apply. Env vars resolve through Services to dependency edges. Detectors: crash loop, image pull failed, container config error, OOMKilled, probe failing, unschedulable, replicas unavailable (positive and negative scenarios each, plus correlation `k8s-database-oom`). kubectl alone gets HOME, KUBECONFIG and cloud credential variables, for exec plugins.
  - Tests: provider against recorded `kubectl get -o json` (grouping, events of replaced pods, headless-Service DNS, no env values in observations, RBAC/auth/context/size errors), allowlist argv validation, CLI with a fake kubectl on PATH through the real local executor (environment passed to kubectl, findings, correlation, graph). docs/kubernetes.md. **Awaiting (deferred by the maintainer):** a diagnose against a real cluster.
- [x] **M4.4 Documentation website** — getting started, rule authoring, provider authoring, rule catalogue generated from `rules/`.
  - Decided: Hugo with the Hextra theme (a Hugo module pinned in `site/go.mod`, so the theme is no dependency of causewalk; Material for MkDocs is in maintenance mode), built in CI only, not published yet. `docs/*.md` stay the single source and read the same on GitHub: `tools/docsite` adds front matter, groups pages (Using Causewalk, Providers, Extending) and rewrites links (other docs → site pages, source files → GitHub, `rules/builtin/` → the catalogue). An unplaced `docs/` page fails the build. The rule catalogue has one page per rule and Go detector (header, description, role in correlation, steps, verification, references, the YAML, test scenarios with their outcome), from the same rule set as `rules list`. Search is built in; the search library is fetched at build time and served from the site, so pages load nothing from third parties. New pages: docs/getting-started.md, docs/rule-authoring.md, docs/provider-authoring.md.
  - Tests: link rewriting, title/front matter, unplaced pages, every rule gets a page, escaping of rule text; `docsite -check` fails on missing pages, files and anchors in the built site (CI job `docs site`: `make site` with Hugo v0.172.2). Reviewed by the maintainer with `make site-serve`.

---

## Later / ideas (unscheduled)

- [x] Explain empty logs (*done 2026-12-16*, unscheduled): instead of "Nothing collected", the TUI logs screen and service detail say why: read failed (with the provider's reason), never started, no output since the window start, collection failed on the target, or no logs for this kind of service. `CapabilityGap` gains an optional `service` (additive schema change); Docker sets it on per-container gaps. Tests: reason table, TUI logs screen, Docker gap service.

- [x] Compose recreate leftovers (*done 2026-12-16*, unscheduled, found on a real server): Go detectors `docker.leftover-container` (a stopped `<12 hex>_<name>` copy left by an interrupted recreate; warning, high) and `docker.compose-name-conflict` (the copy and the container holding the name belong to different Compose projects, i.e. both declare that `container_name`; warning, medium). One finding per copy. Scenarios: 2 positive + 1 negative and 1 positive + 1 negative; unit test for the split.

- [x] Dependency graph as terminal trees (*done 2026-12-16*, unscheduled): `causewalk graph -o tree` and the TUI map (`m`) draw entry points down to what they depend on, shared services expanded once (`↑ above`), cycles marked (`↺`); in the TUI with severity markers and the likely root cause. Tests: tree layout with a shared node, a cycle without entry point and evidence; golden `graph.tree.txt`.

- [x] TUI live logs (*done 2026-12-15*, unscheduled): `F` on the logs screen follows a Docker container's new lines (`GET …/logs?follow=1`, read-only), redacted line by line; stops on leaving the screen. A container that is not running is refused with its status (dockerd would end the stream at once), and a stream the daemon ends says so. The TUI shows log times in the local zone, opens logs at the newest lines and lists containers by their own name when Compose did not derive it (two `backend` rows were indistinguishable on a real host). Kubernetes (`kubectl logs --follow` in the allowlist) and the journal are not followed yet. Tests: fake daemon follow stream (multiplexed and TTY, cancel, 404), engine redaction across lines, TUI start/stop/leave/unsupported, CLI wiring end to end.

- Kafka, RabbitMQ, MySQL, MongoDB providers (good community candidates)
- Restricted Docker API proxy support (GET-only socket proxy) documented and tested
- Opt-in, gated remediation actions (backup → act → verify), never default
- `causewalk explain <finding-id>` with links to docs
- HTML report export
- Windows targets (community)

## Principles for scheduling

1. Ship the narrowest thing that answers "why is it broken?" before anything that answers "what does it look like?".
2. Every rule needs scenarios; rules without tests don't merge.
3. No milestone adds a write/mutating capability.
4. Prefer a smaller release on time over a bigger one late.
