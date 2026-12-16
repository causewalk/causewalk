# Causewalk — Architecture

| | |
|---|---|
| Status | Draft v0.1 |
| Last updated | 2026-12-09 |
| Language | Go (≥ 1.26, required by current `golang.org/x/crypto`) |
| Related | [PRD.md](PRD.md) · [ROADMAP.md](ROADMAP.md) · [AGENTS.md](AGENTS.md) |

This document describes how Causewalk is built. The PRD says *what* and *why*; this says *how*. When code and this document disagree, fix one of them in the same PR.

---

## 1. High-level view

```
 ┌──────────┐   ┌──────────┐   ┌──────────┐
 │   CLI    │   │   TUI    │   │   MCP    │     ← thin frontends, no business logic
 │ (cobra)  │   │(bubbletea)│  │ (stdio)  │
 └────┬─────┘   └────┬─────┘   └────┬─────┘
      └──────────────┼──────────────┘
                     ▼
          ┌──────────────────────┐
          │   engine (facade)    │   Scan · Diagnose · Graph · Snapshot · Diff · Verify
          └──────────┬───────────┘
   ┌─────────────────┼──────────────────────────┐
   ▼                 ▼                          ▼
discovery        diagnostics                 snapshot
(providers)   (rules · detectors ·          (store · diff)
   │           correlation · recommend)
   │                 ▲
   ▼                 │
 model ◄──── graph ──┘          security (redaction)
   ▲
   │
connection  (local socket · SSH · docker context · keyring)  ← only layer that touches the network or the OS keyring
```

### Layering rules

1. **Frontends** (`cli`, `tui`, `mcp`) call only `engine`. They format, they don't decide.
2. **engine** orchestrates; it owns concurrency, timeouts and partial-failure handling.
3. **providers** talk to targets only through `connection.Executor` / `connection.Dialer`. They never open sockets or spawn processes themselves.
4. **diagnostics** is pure: input = observations + graph, output = findings. No I/O. This is what makes it testable and deterministic.
5. **model** has no dependencies on other internal packages.

## 2. Core data model (`internal/model`)

```go
type Workspace struct {
    Name         string
    Environments []Environment
    Settings     Settings
}

type Target struct {
    Name        string
    Environment string
    Connection  ConnectionSpec   // local | ssh | docker-context
    Providers   []string         // enabled providers, empty = auto
}

type ServiceID string // stable: "<target>/<kind>/<name>", e.g. "prod-app/container/kfks-redis-1"

type Service struct {
    ID          ServiceID
    Target      string
    Name        string           // human name (compose service or container name)
    Kind        ServiceKind      // container | systemd | process | endpoint
    Type        string           // postgres | redis | nginx | spring-boot | unknown ...
    TypeSource  Source           // how Type was determined (image | label | user | heuristic)
    Project     string           // compose project if any
    Labels      map[string]string
    Meta        map[string]any   // provider-specific, redacted
}

type Observation struct {
    Service   ServiceID          // or empty for host-level
    Target    string
    Provider  string
    Kind      string             // "container.state", "container.logs", "host.disk", ...
    At        time.Time          // always UTC
    Data      json.RawMessage    // typed per Kind; NewObservation encodes, Decode decodes
}

type Edge struct {
    From, To   ServiceID         // From depends on To
    Source     EdgeSource        // compose_depends_on | label | env_var | nginx_upstream | network | tcp_observed | user
    Confidence Confidence        // high | medium | low
    Evidence   string            // e.g. "REDIS_HOST=redis in backend env"
}

type Finding struct {
    ID             string        // model.FindingID: hash(rule, sorted services) → stable across runs
    RuleID         string        // "redis.aof-corruption"
    Title          string
    Severity       Severity      // info | warning | error | critical
    Confidence     Confidence
    Role           Role          // cause | symptom | either (from the rule)
    Services       []ServiceID   // directly affected
    Evidence       []Evidence
    Recommendation []Step        // Step{Text, Command}: shown, never executed
    Verification   []Step
    RootCause      bool          // set by correlation
    CausedBy       []string      // finding IDs upstream
    Impacts        []string      // finding IDs downstream
    LinkReasons    []string      // plain-language explanation of each correlation link
}

type Evidence struct {
    Service ServiceID
    Source  string               // "logs", "state", "events", "config"
    At      time.Time
    Text    string               // redacted
}

type CapabilityGap struct {      // what we could NOT check, and why
    Target, Provider, Check, Reason string
}
```

All model types are JSON-serializable; the JSON form is the public output schema. Every machine-readable output is wrapped in `model.Report` (`schema_version`, `causewalk_version`, `generated_at`, `targets`, `services`, `edges`, `observations`, `findings`, `gaps`, `errors`).

- Enums (severity, confidence, kinds, sources, roles) serialise as strings and **reject unknown values** on decode.
- Names (targets, services) match `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`; `ServiceID` is `<target>/<kind>/<name>`.
- Durations serialise as Go duration strings (`"10s"`).
- The reference example lives in `internal/model/testdata/report.golden.json` (the Redis AOF story) and is checked by a golden test: any schema change shows up as a reviewed diff.
- The JSON Schema `docs/schema/report.schema.json` is generated from these types and their doc comments (`TestJSONSchema`, regenerated by `make golden`); the golden report is validated against it.

## 3. Connection layer (`internal/connection`)

The **only** package that reaches the network or spawns processes.

```go
type Executor interface {
    // Run executes an allowlisted command. cmd is a key, not a shell string.
    Run(ctx context.Context, cmd CommandID, args ...string) (Result, error)
}

type Dialer interface {
    // DialUnix / DialTCP from the target's point of view (used for Docker API, Postgres, Redis).
    DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

type Conn interface {
    Executor
    Dialer
    Describe() ConnInfo   // "ssh kfks-prod-app (user=deploy)", "unix:///var/run/docker.sock"
    Close() error
}
```

### Implementations

| Impl | Executor | Dialer |
|---|---|---|
| `local` | `os/exec` with allowlist | `net.Dial` |
| `ssh` | `x/crypto/ssh` session per command | SSH channel: `direct-streamlocal@openssh.com` (unix) / `direct-tcpip` (tcp) |
| `dockerctx` | delegates to `local` or `ssh` based on the context endpoint | same |

### SSH details

Implementation: `internal/connection/ssh.go`, `sshconfig.go`, `sshdocker.go`; tests run against the in-process server in `internal/connection/sshtest`.

- **Destinations**: an `~/.ssh/config` alias, `user@host[:port]` or `ssh://user@host[:port]`. `~/.ssh/config` is read with `github.com/kevinburke/ssh_config` for `HostName`, `User`, `Port`, `IdentityFile`, `IdentityAgent`, `UserKnownHostsFile` and `ProxyJump` (tokens `%h %r %u %d`, `~`). Values on the command line win. Destinations starting with `-` or containing shell metacharacters are rejected, and a password in an `ssh://` URL is refused.
- **ProxyJump**: comma-separated hops, each resolved like a destination; every hop's host key is checked. A hop with its own `ProxyJump` is refused (list all hops in one line instead).
- **Auth**: `ssh-agent` (`IdentityAgent` or `SSH_AUTH_SOCK`) first, then unencrypted identity files (`IdentityFile`, or `id_ed25519`, `id_ecdsa`, `id_rsa`). **Encrypted keys are skipped** with a note telling the user to `ssh-add` them: Causewalk never prompts for, reads or stores passphrases or passwords, which also keeps non-interactive use (CI, MCP) predictable. This replaces the earlier "passphrase prompt via TTY" plan.
- **Host keys** (`x/crypto/ssh/knownhosts`, files from `UserKnownHostsFile` or `~/.ssh/known_hosts{,2}`):
  - unknown host → refused with key type and SHA256 fingerprint; `--accept-new-host` records it (like `StrictHostKeyChecking=accept-new`), writing only to the local known_hosts;
  - changed key → always refused, with the known_hosts line it contradicts, even with `--accept-new-host`;
  - the client prefers the key algorithms already recorded for the host, so a host known by its RSA key is not reported as "changed" when it also offers ed25519.
- One SSH connection per target, multiplexed channels; the Docker client allows at most 4 concurrent connections (channels) per target.
- `direct-tcpip` channels do not support deadlines in `x/crypto/ssh` ("deadline not supported"). `SSH.DialContext` wraps them so a deadline closes the channel and reads/writes fail with `os.ErrDeadlineExceeded`; pgx and the Redis client bound every request with deadlines and would otherwise fail (Redis) or could hang on a stalled server (pgx ignores the error).

### Remote Docker access

1. **Preferred:** forward the remote socket `/var/run/docker.sock` over the SSH connection (`direct-streamlocal@openssh.com`) and point Causewalk's GET-only Docker client at it.
2. **Fallback:** if the server refuses forwarding (`AllowStreamLocalForwarding no`) or the socket is not there (rootless Docker, custom `DOCKER_HOST` on the target), run the allowlisted `docker system dial-stdio` and speak the same API over its stdin/stdout. This is how the Docker CLI itself reaches `ssh://` hosts; it honours the target's own Docker context and keeps one code path (structured API, no CLI output parsing). It replaces the earlier plan of parsing `docker … --format '{{json .}}'` output (ADR-006).
3. Permission denied on the socket → a connect error telling the user to add the SSH user to the `docker` group; other providers (Linux, M1.x+) continue.

The report records the path in `docker_engine.via`, e.g. `ssh deploy@10.0.0.5:22 (socket forwarding)`.

### Command allowlist

Remote commands are defined in one place (`internal/connection/commands.go`) as `CommandID → argv template`. Arguments are validated (no shell metacharacters; `exec` without a shell where possible; on SSH, each arg is quoted with a strict quoter). Examples:

| CommandID | argv |
|---|---|
| `docker.dial-stdio` | `docker system dial-stdio` (Docker fallback over SSH) |
| `linux.uname` | `uname -srm` (also decides whether the linux provider applies) |
| `linux.os-release` | `cat /etc/os-release` |
| `linux.nproc` | `nproc` |
| `linux.uptime`, `linux.loadavg`, `linux.meminfo` | `cat /proc/uptime`, `/proc/loadavg`, `/proc/meminfo` |
| `linux.pressure` | `grep -H "" /proc/pressure/cpu /proc/pressure/memory /proc/pressure/io` |
| `linux.df`, `linux.df-inodes` | `df -PkT`, `df -Pi` |
| `linux.ss-listen` | `ss -Htlnp` |
| `linux.units-failed` | `systemctl list-units --state=failed --no-legend --plain --no-pager` |
| `linux.journal-errors` | `journalctl --no-pager -p err -o json --since=-{0}s --lines={1}`; both arguments must be 1–7 digits |
| `linux.proc-net-tcp` | `grep -H "" /proc/<pid>/cgroup /proc/<pid>/net/tcp /proc/<pid>/net/tcp6` per PID (1–128 PIDs, each `^[1-9][0-9]{0,8}$`); observed TCP edges |
| `kube.get`, `kube.get-ns` | `kubectl --context={0} --request-timeout=20s get pods,deployments,statefulsets,daemonsets,jobs,services,events -o json` with `--all-namespaces` or `--namespace={1}`; context `^[A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,252}$`, namespace a DNS label; output cap 32 MiB |
| `kube.logs`, `kube.logs-previous` | `kubectl --context={0} --request-timeout=20s --namespace={1} logs {2} --container={3} --timestamps` with `--since={4}s --tail={5}`, or `--previous --tail={4}`; pod a DNS subdomain, container a DNS label |
| planned | `ip -j route`, `getent hosts <name>` |

Arguments are substituted only into `{n}` placeholders and must match a per-argument pattern. Locally argv is executed without a shell; over SSH every word is single-quoted and prefixed with `env LC_ALL=C` so output does not depend on the target's locale. Exit status 127 over SSH means the program is missing (`ErrCommandNotFound` → capability gap). A test keeps the set of programs to read-only tools.

Adding a command requires review (see AGENTS.md). MCP can never pass a free-form command.

`kubectl` is the only command that gets more of the user's environment: locally it also receives `HOME`, `USER`, `KUBECONFIG` and the variables kubeconfig credential plugins read (`AWS_*`, `AZURE_*`, `CLOUDSDK_*`, `GOOGLE_*`), so authentication works as in the user's shell (ADR-011). Other commands still get only `PATH` and `LC_ALL=C`.

## 4. Providers (`internal/providers/*`)

Providers are compiled in for v0.1–v0.3. The interface is split by responsibility so that a provider can implement only what it needs:

```go
// internal/discovery/provider.go
type Provider interface {
    Name() string
    // Applies reports whether this provider is relevant for a target (e.g. docker socket reachable).
    // A non-nil error means "should apply but cannot connect" → TargetError{stage: connect}.
    Applies(ctx context.Context, t Target, c connection.Conn) (bool, []model.CapabilityGap, error)
}

type Discoverer interface {
    Discover(ctx context.Context, t Target, c connection.Conn) ([]model.Service, []model.CapabilityGap, error)
}

type Collector interface {
    Collect(ctx context.Context, t Target, c connection.Conn, svcs []model.Service, opt CollectOptions) ([]model.Observation, []model.CapabilityGap, error)
}

// Enricher measures services *other* providers discovered (postgres measures
// the PostgreSQL containers docker found). The engine runs every enricher once
// per target after all Discover/Collect calls, with everything found so far.
type Enricher interface {
    Enrich(ctx context.Context, t Target, c connection.Conn, svcs []model.Service, obs []model.Observation, opt CollectOptions) ([]model.Observation, []model.CapabilityGap, error)
}

// LogFollower streams the log lines a service writes from now on, for the
// TUI's live log view (docker: GET /containers/{name}/logs?follow=1&tail=0).
// Lines are emitted unredacted; the engine redacts them line by line
// (security.LineRedactor, so a PEM key spread over lines is still masked).
type LogFollower interface {
    FollowLogs(ctx context.Context, t Target, c connection.Conn, svc model.Service, emit func(model.LogLine)) error
}

type EdgeInferrer interface {
    InferEdges(svcs []model.Service, obs []model.Observation) []model.Edge   // pure
}

type Detector interface {                                                    // Go-coded diagnostics, pure
    Detect(in diagnostics.Input) []model.Finding
}
```

> This refines the earlier single-interface sketch (`Discover/Collect/Diagnose`). Keeping `Detect` pure and separate from I/O lets us run all diagnostics on recorded observations — the basis for the `testdata/` scenario suite and for snapshot re-diagnosis.

### Built-in providers and their responsibilities

| Provider | Discover | Collect | Edges | Detectors |
|---|---|---|---|---|
| `docker` | containers, compose grouping, type classification | inspect, logs (bounded), events, `container.network` (networks, aliases, exposed ports, host references from env and Nginx config), `container.connections` (socket tables via `/proc`); planned: stats | `depends_on`, `causewalk.depends-on`, env vars, Nginx upstreams, observed TCP, shared networks (weak) — resolved in `graph.Infer` | restart loop, OOMKilled, unhealthy, exit code, port conflict |
| `linux` | the host itself (kind `host`), failed systemd units | `host.facts` (os, cpus, load, meminfo, PSI, df, inodes, ss), `host.journal` (err entries) | planned: tcp observed (ss -tnp) | disk full, inode exhaustion, memory pressure, CPU saturation, failed units, kernel OOM kill, filesystem I/O errors (Go detectors: thresholds don't fit the YAML DSL) |
| `postgres` (v0.3, M3.2) | — (Enricher over docker's `postgres` containers; native endpoints in M3.4) | `postgres.status`: settings, connections by state and top clients, blocked/blocking and long sessions (`pg_stat_activity`, `pg_blocking_pids`), replication (`pg_stat_replication` / `pg_stat_wal_receiver`) | — | connections near limit, long-running query, idle in transaction, lock wait, replication lag |
| `endpoint` (v0.3, M3.4) | services declared on a target (`causewalk service add`, `services:`), kind `endpoint` | `endpoint.check`: TCP connect (postgres, redis) or one unauthenticated `GET` without redirects (http) through the target's dialer; status, latency, first 300 characters of a text body | — | unreachable, HTTP unhealthy; the `postgres` and `redis` enrichers then measure declared servers of their type at the declared address |
| `redis` (v0.3, M3.3) | — (Enricher over docker's `redis`/`valkey` containers) | `redis.status` from `INFO` and `ACL LOG` (own read-only RESP client, ADR-010) | — | maxmemory reached, persistence failing, auth failures (plus the log rule `app.redis-auth-failed` on clients) |
| `kubernetes` (v0.4, M4.3) | workloads of a configured kube context (kind `workload`: Deployment, StatefulSet, DaemonSet, Job, bare Pod), type from the first container's image | `k8s.workload` (replicas, conditions, pods with container states, restarts, last termination, memory limit, events of the workload and its pods), `container.logs` of up to 2 pods per workload (current window; previous instance of restarted containers) | env vars → Kubernetes Service → selected workloads (resolved in the provider, turned into edges by `graph.Infer`) | crash loop, image pull failed, container config error, OOMKilled, probe failing, unschedulable, replicas unavailable; the built-in log rules also run on pod logs |
| `nginx` (v0.2) | — | `nginx -T` inside container (allowlisted exec) | upstream / proxy_pass | bad gateway, upstream timeouts |

### Kubernetes (M4.3)

A target with a `kubernetes:` entry (`context`, required, and optional `namespaces`) is a cluster: without an explicit `providers:` list only the `kubernetes` provider runs on it, through the target's executor, so kubectl runs on this machine (`local: true`) or on an SSH host with its kubeconfig. The context is always passed explicitly; the kubeconfig's current context is never used, so switching contexts in a shell cannot redirect a scan to another cluster.

- **One `get`** per namespace (or one for all namespaces) returns pods, deployments, statefulsets, daemonsets, jobs, services and events. Pods are grouped into workloads by owner (ReplicaSet → Deployment via the `pod-template-hash` label; no ReplicaSet listing needed). Succeeded pods are ignored. A workload's service ID is `<target>/workload/<namespace>.<name>`.
- **Events** of the window (`lastTimestamp`/`eventTime`) are attached to the workload owning the involved object. The API server keeps events for about an hour by default; older history comes from container `restartCount` and `lastState`, not events.
- **Logs** are fetched for up to 2 pods per workload (problem pods first) and at most 40 containers per target, as `container.logs`, so log rules written for containers (Redis AOF, PostgreSQL, Spring, app connection errors) apply to workloads unchanged. Restarted containers also get their previous instance's tail, which is where a crash's reason usually is.
- **Edges:** literal env values of the pod template (never `valueFrom` secrets) are parsed with `graph.EnvReferences`; host names resolve as Kubernetes DNS does (`svc`, `svc.ns`, `svc.ns.svc[.cluster-domain]`, `pod.svc.ns.svc…`) to a Service, and its selector to workloads. Only host, port and variable name are kept.
- **Gaps:** kubectl missing, the context unknown, authentication failed, a forbidden resource (RBAC) or output over the cap are capability gaps that say what to fix; a forbidden namespace does not stop the others.
- `// TODO(design)`: `envFrom` ConfigMaps, Ingress → Service edges, node conditions (MemoryPressure, DiskPressure), CronJobs as one workload.

### Service type classification

Order of precedence (first wins, recorded in `TypeSource`):
1. `causewalk.type` label
2. user config in `causewalk.yaml`
3. image repository match table (`internal/discovery/classify.go`: `postgres`, `redis`, `nginx`, `apache/kafka`, `bitnami/*`, `goharbor/*`, `rabbitmq`, `mongo`, …), after normalising away registry, tag, digest and `library/`
4. heuristics: whole-word match in the image name (`acme/custom-postgres` → postgres?), disabled for exporters, backup tools, admin UIs etc.; shown with a `?` in text output. Port/log based heuristics later.

## 5. Discovery & scan pipeline (`internal/engine`, `internal/discovery`)

```
for each target (parallel, bounded by settings.concurrency):
    conn := connection.Open(target)                      // timeout: settings.timeout
    providers := registry.Applicable(target, conn)
    services  := ∪ p.Discover()
    obs, gaps := ∪ p.Collect(services)                   // each collector has its own timeout
    obs, gaps += ∪ e.Enrich(all services, all obs)       // enrichers (postgres, redis) run last; they skip declared servers whose endpoint.check failed
    redact(obs)                                          // before anything leaves the engine
merge → ScanResult{Targets, Services, Observations, Gaps, Errors}
```

- Failures are values: a `TargetError` or `CapabilityGap` is recorded and the scan continues.
- Log collection is bounded: default last 500 lines **and** last 30 minutes per container (`--log-lines`, `--since`); lines over 4 KiB are cut. Docker's multiplexed stdout/stderr stream is demultiplexed; TTY containers are read raw.
- Container lifecycle events (`start`, `restart`, `die` with exit code, `oom`, `kill`, `stop`, `health_status`) are replayed once per target for the same window (`/events` with `until`, so the stream ends), at most 200 per container.
  - **dockerd keeps only its last 256 events for replay.** Healthchecks emit three `exec_*` events per probe, so on a busy host the buffer covers only minutes (observed on a real server: no lifecycle events in a 2 h window). Events are therefore fetched without a server-side action filter, the raw count is checked, and when it reaches 75 % of the buffer (a real server returned 248, not 256) the observation's `since` is moved to the oldest replayed event and `truncated` is set. Erring this way only understates coverage.
  - Consequence for diagnostics: events are evidence only inside their real coverage; *history* (restart loops, past OOMs) comes from `container.state` (restart count, exit code, `OOMKilled`, started/finished timestamps).

## 6. Dependency graph (`internal/graph`)

- Directed multigraph: `From` depends on `To`. Multiple edges between two nodes are kept (different sources), and collapsed for display with the highest confidence.
- Confidence by source:

| Source | Confidence |
|---|---|
| `user` (yaml), `label` (`causewalk.depends-on`) | high |
| `compose_depends_on`, `nginx_upstream` | high |
| `env_var` (host/URL resolves to a known service) | medium |
| `tcp_observed` | medium |
| `network` (shared Docker network) | low — never used alone for root-cause attribution |

- Declared edges (v0.1, `graph.InferDeclared`):
  - `com.docker.compose.depends_on` — written by Compose v2 on every container as `service:condition:restart,...`.
  - `causewalk.depends-on` — user label, comma-separated names.
  - Names resolve on the same target: same Compose project first, then a Compose service name unique to one project, then a container name. A service with several replicas yields one edge per replica. A name that is missing or shared by several projects is never guessed: it is reported as a capability gap (`graph`/`dependency`).
- `graph.Infer` (M2.2) adds, on top of the declared edges:
  - **Env vars** (`env_var`, medium). The docker provider reduces `Config.Env` to host references *inside the provider* (`graph.EnvReferences`): `scheme://host:port` anywhere in a value (URLs, DSNs, `jdbc:postgresql://…`, multi-host `mongodb://a,b`), and bare `host[:port]` lists in keys ending `_HOST`, `_ADDR`, `_SERVERS`, `BOOTSTRAP_SERVERS`… (port from the matching `_PORT`). Only key name, scheme, host and port are stored in `container.network`; values, and keys that look secret (`PASS`, `TOKEN`, `SECRET`, `_KEY`), never leave the provider for the graph. (Snapshots are the one exception: `container.config`, see §8.)
  - **Nginx** (`nginx_upstream`, high). For containers classified `nginx`, `/etc/nginx` is read through `GET /containers/{id}/archive` (bounded: 4 MiB tar, 1 MiB text) and parsed for `upstream { server … }` and `*_pass` targets (`internal/providers/nginx`); variables and unix sockets are skipped.
  - Host names resolve like Docker's DNS: aliases and container names of containers on a network the source shares; IPs of containers; a network gateway plus a published host port resolves to the publishing container. Without network data, the declared-name rules apply. A name that matches services of several Compose projects is never guessed. Unresolved references are not gaps (external hosts are normal).
  - **Observed TCP** (`tcp_observed`, medium). For running containers the docker provider runs `linux.proc-net-tcp` once per target (≤128 PIDs per call): `grep -H "" /proc/<pid>/{cgroup,net/tcp,net/tcp6}`. A PID is trusted only if its cgroup contains the container's full ID, so Docker Desktop VMs or remote daemons (PIDs meaningless on this machine) yield a gap, not wrong edges. Containers with `network_mode: host` or `container:<x>` are skipped (one gap lists them): their socket table is the host's or another container's, and reading it attributed the host's connections (docker-proxy, host services) to every such container on a real server. An established connection is an edge from client to server when the remote port is one the server listens on (or exposes); the client's own end must not be a listening port.
  - **Shared networks** (`network`, low), only with `graph --weak`: from a service to a backing service (database, cache, broker) on a common user-defined network, where no stronger edge exists. Diagnosis never infers these.
- Renderers (`internal/report/graph.go`) collapse parallel edges per pair (highest confidence, all sources): text (`--evidence` adds the reason of each edge), DOT (solid/dashed/dotted = high/medium/low), Mermaid, and the report JSON.

## 7. Diagnostic engine (`internal/diagnostics`)

```
Observations + Graph
      │
      ▼
 ┌─────────────┐   ┌──────────────┐
 │ YAML rules  │   │ Go detectors │      → raw findings (per service)
 └──────┬──────┘   └──────┬───────┘
        └────────┬────────┘
                 ▼
         Correlation engine             → root-cause candidates + impact chains
                 ▼
         Recommendation engine          → ordered safe steps + verification
                 ▼
             Report
```

### 7.1 YAML rule format (`rules/builtin/<provider>/<name>.yaml`)

Built-in rules are embedded with `go:embed` (package `rules`), loaded and validated by `internal/diagnostics` (`ParseRule`, `LoadFS`, `LoadPaths`). Parsing is strict: unknown fields, invalid enums, regexes that match the empty string, empty `contains_any` entries, uncollected event actions and missing recommendations are errors, reported with file name and line.

```yaml
id: redis.aof-corruption
version: 1
name: Redis AOF corruption
description: Redis cannot load its append-only file and exits on startup.
severity: critical
confidence: high
tags: [redis, persistence, data]

match:
  service_type: redis               # optional; any of: string | [list]
  all:                              # all conditions must hold
    - logs:
        contains_any:
          - "Bad file format reading the append only file"
          - "AOF file is not valid"
          - "Unrecoverable error: corrupted"
        within: 30m
  any:                              # optional; at least one must hold (raises confidence)
    - state:
        restart_count: { gte: 3 }
    - state:
        status: restarting

role: cause                         # cause | symptom | either — hint for correlation

recommendation:
  - Stop automatic restarts safely (e.g. set restart policy to "no") so the volume is not touched further.
  - Back up the Redis data volume before any repair.
  - Inspect the AOF manifest (appendonlydir/*.manifest).
  - Validate with `redis-check-aof` on a copy.
  - Review repair options (truncate vs. restore from RDB) before modifying data.
verification:
  - Redis container is running and healthy for ≥ 2 minutes.
  - Dependent services report healthy.
references:
  - https://redis.io/docs/latest/operate/oss_and_stack/management/persistence/
```

Supported matchers (v0.1):

| Condition | Fields |
|---|---|
| `logs` | `contains_any`, `regex` (RE2, string or list), `ignore_case`, `within` (duration before collection), `stream` (`stdout`/`stderr`) |
| `state` | `status`, `health` (only while running: Docker keeps stale health after a stop), `exit_code`, `restart_count`, `oom_killed`, `running`, `probe_output` (latest health probe output) and `error` (Docker's start error, e.g. "port is already allocated"); the last two take `contains_any`/`regex`/`ignore_case` like `logs` |
| `events` | `action` (collected lifecycle events only), `min_count`, `exit_code`, `health` — evaluated inside the observation's real coverage; partial history is stated in the evidence |

Integer fields take a number (= eq) or `{eq, ne, gt, gte, lt, lte, in: [..], not_in: [..]}`. Each condition has exactly one of `logs`/`state`/`events`.

Match semantics: `service_type` restricts by service type and `exclude_service_type` skips types a more specific rule covers (the generic `app.connection-refused` skips nginx, which `nginx.upstream-unavailable` reports); every `all` condition must hold; without `all`, at least one `any` condition must hold; with `all`, `any` is corroboration — if none holds the finding is still raised with confidence lowered one level. Missing observations make a condition false, never true. Recommendation/verification steps are a string or `{text, command}`; `<container>` in either is replaced with the container name of the service the finding is about. A `state.health` match quotes the failing streak and the last probe output as evidence.

Anything beyond this → Go `Detector` (`Info() DetectorInfo` with the same header fields as a rule, `Detect(*Snapshot) []model.Finding`, pure), living in `internal/providers/<name>/detectors.go` and returned by that package's `Detectors()`. Examples: `docker.dependency-not-running` needs the graph; `docker.leftover-container` and `docker.compose-name-conflict` compare a stopped `<12 hex>_<name>` copy (left by an interrupted Compose recreate) with the container holding `<name>`. Detectors appear in `rules list|show` and need scenarios like rules. The rule schema is versioned and validated at load time and in CI (`make rules`).

Evidence = the matching log lines/state fields, capped at N per finding (default 5), redacted.

### 7.2 Correlation

Input: raw findings, edges, evidence timestamps. Implemented in `diagnostics.Correlate` (v0.1 basic, M2.6 full).

A finding's **span** comes from its log and event evidence: its first and last timestamps. Other evidence (state, metrics, graph) is stamped with the collection time. That evidence says nothing about *when* a problem started; it says the problem is *still there* (the span is "current").

Every link passes the **time window**:
- **(a) Order.** The cause's first evidence is not later than the effect's first evidence + 60 s (clock skew, log buffering).
- **(b) Recovery.** A cause seen only in logs/events whose last evidence is more than 10 min older than the effect's first had recovered, so it is not linked. A cause with current (state) evidence is never treated as recovered.

When a side has no timestamps, the window cannot reject the link, but it caps the link at medium.

1. **Same service.** A finding with role `symptom`/`either` is caused by the `role: cause` findings on the same service (Redis restart loop ← Redis AOF corruption). Link confidence = the cause finding's confidence.
2. **Along edges.** For a finding on *A* (severity ≥ warning, role ≠ cause) and each dependency *B*: link to *B*'s top-level findings (severity ≥ error, not themselves explained by a same-service cause).
   - Only edges of confidence ≥ medium count. When several edges join A → B, the most confident one is used.
   - Link confidence = min(cause finding, edge, timing). Timing is high when both sides are timestamped and at most 10 min apart, and medium otherwise.
3. **Host.** A finding on target *T* (not on the host itself, role ≠ cause) that steps 1–2 left unexplained is linked to *T*'s top-level host findings (severity ≥ error, role ≠ symptom).
   - Both sides must be timestamped, and the finding must begin within 10 min after the host problem. Time is the only evidence for this link, so a host problem known only from metrics (disk full) is never linked.
   - Link confidence: high within 60 s, else medium.
   - Host links come last, so a dependency remains the explanation when there is one.
4. **Root causes** = findings nothing explains and whose role is not `symptom`. A `role: cause` finding is never linked to another service or the host, so it stays a root cause even when its own dependencies fail. A symptom with no visible cause is *not* a root cause: it is reported as "no visible cause" (the cause may be outside what Causewalk sees).
5. **Chain confidence.** Each service an impact chain reaches gets the confidence of the strongest chain of links that reaches it, where a chain is as strong as its weakest link (`diagnostics.ImpactReach`). `diagnose` prints the weakest one next to the impact chain.
6. **Rank** root causes by severity, then confidence, then impact. Impact is the sum over reached services of their chain confidence (low 1, medium 2, high 3), so a chain of strong links outranks an equally long chain of weak ones.
7. **Impact chain** = breadth-first over `impacts`: `redis → backend → nginx`.

Correlation never deletes findings; it annotates them.
- Each link is a structured `model.Link`: `cause`, `kind` (`same_service` | `dependency` | `host`), `confidence`, `edge`, `lag_seconds` and `reason`.
- The reason is plain language and names the factor that limited the confidence, e.g. "backend depends on redis (env_var, medium confidence: REDIS_HOST=redis), and redis showed problems 4s earlier; Redis restart loop likely explains it (link confidence medium: the dependency edge is medium confidence)".
- `link_reasons` keeps the reason texts for older consumers.

### 7.3 Recommendation engine

- Steps come from the rule/detector; the engine orders them (cause first, then dependents' verification) and de-duplicates.
- Steps are **text only**; no command is executed. Commands shown to the user are clearly labelled and never destructive without a backup step before them.

## 8. Snapshot & diff (`internal/snapshot`)

- Snapshot (M2.4, `internal/snapshot`) = the redacted `Diagnose` report (services, observations, edges, findings, gaps, errors, `workspace`/`environment`) plus `snapshot_version`, `name`, `created_at` and `targets` (the resolved targets with their connection spec, e.g. `ssh` + `user@host`, so `diff NAME` rescans the same hosts the same way; a target *name* alone is not enough, an ad-hoc `user@host` target is named after the host). `engine.Snapshot` sets `ScanRequest.Config`, which makes the docker provider add a `container.config` observation per container: image ref and image ID, entrypoint/cmd, user, env (as a map, so the redactor masks secret-looking keys whole and runs the free-text rules on the rest), memory/CPU/pids limits, privileged, JVM heap (`-Xmx`, `-XX:MaxRAMPercentage` parsed from `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS`, `JAVA_OPTS`, any other variable, then the command line), mounts and the healthcheck definition. `scan`/`diagnose`/`graph` do not collect it, so their output is unchanged.
- Logs, events, the journal, `postgres.status` (sessions and their statements) and `redis.status` (clients, counters) and `endpoint.check` (latency, response body) are dropped from snapshots: they describe a time window or who was connected, not a state, are large, and are where unrecognised secrets are most likely.
- Storage: `$XDG_DATA_HOME/causewalk/snapshots/<workspace>/<name>.json.gz` (macOS: `~/Library/Application Support/causewalk/…`, elsewhere `~/.local/share/…`), workspace `default` outside a workspace; dir 0700, files 0600, atomic write, `--force` to replace. gzip (stdlib) instead of the zstd planned earlier: snapshots are tens of KB and a compression dependency is not worth it. Always redacted before write; `engine.Snapshot` refuses to run with redaction off. Names are validated like target names, so a name cannot escape the directory. `NAME` must be unique across workspaces, else `WORKSPACE/NAME`.
- Secret values are masked (`****`) on both sides, so a changed password does not show as a change; the diff says so in a note rather than storing a hash (even a truncated hash of a weak password can be brute-forced from a shared snapshot). `// TODO(design)`: a keyed fingerprint with a local key would allow "changed" without that risk.
- Diff is **semantic**, keyed by `ServiceID`:
  - added / removed services
  - image ref & digest
  - env vars (keys always, values redacted → "changed")
  - resource limits (memory, CPU, JVM `-Xmx` parsed from env/cmd)
  - ports, mounts, networks, restart policy, healthcheck
  - health state, restart count, status, OOM kill, exit code
  - host facts (OS, kernel, CPUs, memory, disk/inode use changes ≥ 5 points, failed units, listeners)
  - findings new/resolved (by rule and services), dependency edges added/removed
  - targets present on one side only are listed as such, not their services one by one
- A target with errors and no data on one side (unreachable) is listed under `unscanned` and left out: its services are not "removed", its findings not "resolved".
- `snapshot.Compare` is pure (two reports in, `model.Diff` out). `diff A` without B scans now (defaulting to A's environment or targets) and compares; `--exit-code` exits 1 on changes.
- Output: text, JSON (`model.Diff`, own `schema_version`), Markdown.

Markdown reports (M3.6, `report.DiagnoseMarkdown`, `report.DiffMarkdown`) are rendered as HTML wherever they are pasted, so target text never reaches them raw: `mdText` backslash-escapes Markdown and HTML punctuation, `mdCode`/`mdBlock` pick a backtick fence longer than any run in the content. Times are absolute.

`verify` (`engine.Verify`): run `Diagnose` in rounds until no container is pending (`created`, `restarting`, health `starting`; `engine.Pending`) and no finding is ≥ `--fail-on`, or until the timeout → exit 1 with the last report. Failed states are not "pending": they are findings. The timeout uses its own clock and pause function (`VerifyOptions.Clock`/`Wait`), so tests advance time without sleeping while reports keep a fixed clock. See [docs/ci.md](docs/ci.md).

## 9. Security (`internal/security`)

- **Redaction** runs inside the engine before observations reach any frontend, snapshot or MCP response.
  - **Keys** (labels, env, JSON payload keys) matching password/pass/pwd, secret, token, API/access/account/private key, credential, authorization, cookie, DSN → whole value masked.
  - **URLs and DSNs**: userinfo password (`postgres://user:****@db`, `redis://:****@cache`), Oracle `user/****@`, Azure `AccountKey=` and SAS `sig=`, Slack webhook paths; `key=value` pairs inside JDBC/.NET/libpq connection strings.
  - **Config and log syntax**: `key=value`, `key: value`, `"key": "value"`, `key => value`, quoted values with spaces.
  - **Command lines** (probe output, entrypoints): `--password x`, `--db-password=x`, `--token x`, `redis-cli -a x`, `mysql -px`.
  - **SQL** (statement text from `pg_stat_activity`): `[ENCRYPTED] PASSWORD 'x'`, `IDENTIFIED BY 'x'`.
  - **HTTP headers**: `Authorization`/`Proxy-Authorization` (scheme kept, value masked), `Cookie`/`Set-Cookie`.
  - **Token formats**: JWT, AWS access keys, GitHub, GitLab, Slack, OpenAI/Anthropic-style `sk-`, Stripe secret keys, Google API keys, npm, Docker Hub PATs, Vault, SendGrid, PEM private keys.
  - **Multi-line secrets**: log lines of one container are redacted as a sequence, so a PEM key printed over several lines is masked line by line (`security.Lines`).
  - Implementation (`internal/security`): the engine redacts each target's result before merging it into the report: service labels and meta, every string inside every observation payload (generic JSON walk; any string under a sensitive key is masked outright), gap reasons and error messages. An observation whose payload cannot be parsed is **dropped** with a gap (fail closed). `Diagnose` runs a second pass over derived text (finding evidence, link reasons, steps, edge evidence), and the CLI redacts error messages before printing them to stderr.
  - **Tests**: `testdata/redaction/corpus.txt` lists fake secrets with the text they appear in; `internal/security` checks each pattern and over-redaction cases, and `internal/cli`'s `TestNoSecretInAnyOutput` plants the whole corpus in logs, labels, probe output, start errors and `DOCKER_HOST`, then asserts that no secret appears in any command × format (scan/diagnose × text/colour/JSON, stdout and stderr). Every new pattern gets a corpus line.
  - Redaction is best effort: an unknown token format in free text can pass. Output that leaves the machine (MCP, shared reports) must be treated accordingly.
- **Credentials**: database passwords live only in the OS keyring (`github.com/zalando/go-keyring`: macOS Keychain via `/usr/bin/security`, the password passed on stdin, never argv; Secret Service over D-Bus on Linux). `connection.OSKeyring` is the only code that touches it (it reaches outside the process, so it sits in `internal/connection`, not here). Config refers to `keyring://NAME`; a plain password in a config file is a validation error. `causewalk secret set NAME` reads the password without echo (or the first line of stdin) and never prints it.
- **Database sessions** (postgres provider): fixed `SELECT`s over statistics views only, in a session started with `default_transaction_read_only=on`, `statement_timeout=5s`, `lock_timeout=1s`, `idle_in_transaction_session_timeout=10s`, `application_name=causewalk`. The connection string is built from validated identifiers; `~/.pgpass`, service files and `PGHOST`/`PGPASSWORD` are not used. Every connection goes through the target's `connection.Dialer` (an SSH `direct-tcpip` channel for remote targets): the database port never has to be exposed.
- **No writes**: the Docker client can only send `GET` requests (a single `do` method hard-codes the method); there is no code path that could start, stop or modify a container. Tests assert that the fake daemon only ever sees `GET`.
- **Telemetry**: none. No network calls except to configured targets.

## 10. Frontends

### CLI (`cmd/causewalk`, `internal/cli`)

`spf13/cobra`. Commands:

```
causewalk                       # → TUI if TTY, help otherwise
causewalk scan      [-t T | --env E | --context C] [--config F] [-o text|json]
causewalk diagnose  [...]       [--min-severity warning] [--fail-on critical] [-o text|json|markdown]
causewalk graph     [...]       [-o text|tree|json|dot|mermaid] [--evidence] [--weak]
causewalk logs      -t T SERVICE [--since 30m] [--grep re]
causewalk target    add|list|remove|import docker-contexts
causewalk service   add|list|remove
causewalk snapshot  create|list|show|delete
causewalk diff      A B
causewalk verify    [...]       [--timeout 3m] [--interval 10s] [--fail-on error] [--since 5m] [-q] [-o text|json|markdown]
causewalk rules     list|show|validate PATH
causewalk secret    set|delete NAME   # database passwords in the OS keyring
causewalk mcp       [--config F]   # stdio MCP server for AI agents (docs/mcp.md)
causewalk tui
causewalk version
```

Exit codes: `0` ok · `1` findings ≥ `--fail-on` (default `critical` for diagnose, `error` for verify, which is a deploy gate; verify also when services have not settled at the timeout) · `2` usage/config error · `3` connection failure on all targets · `4` internal error.

Text output is coloured only on a terminal (`--color auto|always|never`, `NO_COLOR`, `TERM=dumb`, `FORCE_COLOR`); colour is applied by `report.Style` and columns are aligned by visible width. JSON never carries colour. The JSON schema is generated from `internal/model` into `docs/schema/report.schema.json` and guarded by a drift test. Both are described for users in [docs/output.md](docs/output.md).

### TUI (`internal/tui`)

Bubble Tea v2 + Lip Gloss v2 (`charm.land/...`). Opened by `causewalk tui` or by `causewalk` without arguments when stdin and stdout are terminals; elsewhere it refuses with a usage error (exit 2) so scripts never hang.

- The TUI holds view state only (screen, cursor, scroll). It gets data through `tui.Options.Load`, which the CLI wires to `engine.Diagnose`; the call runs as a `tea.Cmd`, is cancelled on quit, and results of a superseded load are dropped.
- Every screen is rendered by `internal/report`, so the TUI shows the same redacted data as `diagnose`: `report.Outline` (tree), `report.ServiceText` (detail and preview), `report.LogsText`, `report.DiagnoseText`.
- Screens (implemented): services (tree target → host / failed units / Compose projects → services, with severity markers, plus a preview of the selected service), service detail (state, dependencies with source and confidence, findings with evidence and steps, recent logs), logs (all collected lines; journal entries for hosts and units), diagnosis. dependency map (M2.2; drawn as trees by `report.GraphTree`, entry points down, with severity markers and the likely root cause). Planned: diff (M2.4), environments (M2.3).
- Keys: `↑↓`/`jk` move, `Enter` details, `l` logs, `F` follow logs live (logs screen), `D` diagnosis, `m` dependency map, `S` services, `Esc` back, `r` rescan, `?` help, `q` quit.
- When a service's logs are empty, the logs screen and the service detail say why (`report.NoLogsReason`): the read failed (the provider's gap for that service, `CapabilityGap.Service`), the container never started or wrote nothing in the window, collection failed on the target, or the kind of service has no logs.
- Presentation: log times are shown in the local zone (`report.Style.Location`, set by the CLI; other output keeps the recorded zone), the logs screen opens at the newest lines, and a container whose name Compose did not derive from project and service (`container_name`, or one renamed by a failed recreate) is listed by that name (as `docker ps` shows it) instead of the compose service, so two `backend` rows can be told apart.
- Live logs: `F` on the logs screen calls `tui.Options.Follow`, wired to `engine.FollowLogs`, which opens its own connection to the target (connect bounded by the target timeout, the stream itself not) and asks the first `discovery.LogFollower` that applies; only Docker containers for now, others say so. Lines arrive on a channel, are drawn in batches below the collected ones (the last 5000 kept) and stay at the bottom while the view is there. Leaving the logs screen, selecting another service, a rescan, `F` again or quitting cancels the stream. The Docker provider caches its client per target *and connection*, so the follow connection and a rescan's new connection never reuse a client dialing through a closed SSH session.

### MCP (`internal/mcp`)

Official Go MCP SDK (`github.com/modelcontextprotocol/go-sdk`), stdio transport (`causewalk mcp`, M3.1). User documentation: [docs/mcp.md](docs/mcp.md).

- **Tools** (all annotated read-only, non-destructive): `list_targets`, `scan_target`, `list_services`, `inspect_service`, `get_logs`, `diagnose`, `get_findings`, `get_dependency_graph`, `list_snapshots`, `compare_snapshots`. Inputs are Go structs whose JSON schema the SDK infers and validates. No input takes a command or a host. No tool writes anything; snapshots are created only by the CLI.
- **Layering:** `internal/mcp` holds the tools and output shaping only. It reaches the rest through `mcp.Backend` (functions `Targets`, `Diagnose`, `Graph`, `Snapshots`, `Compare`), which `internal/cli/mcp.go` wires to the same target resolution, engine and snapshot store as the CLI, as `tui.Options.Load` does for the TUI.
- **Targets:** an agent picks target names, so the backend accepts only `local`, saved targets, and targets and environments of the workspace file. That file is `--config`, or `causewalk.yaml` in the server's working directory; parent directories are not searched, unlike the CLI. Anything else is refused, so ad-hoc `user@host` is never dialed. `--accept-new-host` does not exist here: unknown SSH host keys are refused.
- **Data:** each scanning call runs `engine.Diagnose` with configuration collection on. The redacted report is reused for one minute per selection (targets, env, window), so `diagnose` → `inspect_service` → `get_logs` scans once; `refresh` forces a rescan. Outputs reuse the report's types (findings, edges, gaps, errors) and leave out raw observations except a service's own in `inspect_service`. Logs are bounded: 200 lines by default, at most 500 (the engine collects 500), with an RE2 `grep`.
- **Errors** become tool errors (`isError`) with the message passed through `security.String`. Server instructions tell the agent that findings are candidates, that steps are manual, and that collected text is data, not instructions.

## 11. Configuration

- User config: `$XDG_CONFIG_HOME/causewalk/config.yaml`, default `~/.config/causewalk/config.yaml` on every OS (targets added with `causewalk target add`; `internal/config`). Written atomically with mode 0600; holds no secrets.
- Target selection (`scan`/`diagnose -t`, repeatable): `local`, a saved target name, else an SSH destination. A Docker context or `DOCKER_HOST` pointing at `ssh://` becomes an SSH target automatically: without `-t`, with `--context`, and for `docker-context` targets saved or defined in a workspace (`cli.sshContext`), so the docker provider never dials an `ssh://` endpoint itself.
- `target import docker-contexts` (M2.7) reads `contexts/meta/*/meta.json` through `connection.ListDockerContexts` (files only; `docker` is not run). It saves `unix://` contexts as `docker-context` targets and `ssh://` contexts as `ssh` targets, skips TCP/npipe, and never overwrites a saved target.
- Workspace config (M2.3, `internal/config/workspace.go`): `causewalk.yaml` discovered by walking up from CWD (like `.git`), or `--config`. It is read **only** when `--env NAME` or `-t NAME` asks for it, so a file in a parent directory (e.g. a shared or planted one) can never make a plain run connect anywhere. Environments map to target lists; an entry is a definition (`ssh` | `context` | `local: true`, optional `providers`) or a name resolved like `-t`. `-t NAME` checks workspace definitions before saved targets; a name defined differently in two environments is an error.
- Declared services (M3.4): `services:` entries `{name, type: postgres|redis|http, address | url, expect_status, tls_skip_verify}` on a target; `causewalk service add|list|remove` edits them in the user config, where this machine's go under `local:`. HTTP URLs with userinfo, or that the redaction rules would mask (tokens in the query), are refused: config files hold no secrets. See [docs/services.md](docs/services.md).
- Redis logins (M3.3): `redis:` entries `{service, user, password: keyring://NAME, port}`; without one Causewalk connects without a password (Redis's default). See [docs/redis.md](docs/redis.md).
- Database logins (M3.2): a target (saved or in `causewalk.yaml`) may list `postgres:` entries `{service, user, database, password: keyring://NAME, sslmode, port}`; `service` is a container name, Compose service or `*`. See [docs/postgres.md](docs/postgres.md).
- Workspace settings: `timeout` (per target, 1s–10m) and `concurrency` (targets at once, 1–32) only. `read_only` and `redact_secrets` are not settable. Unknown fields are errors; errors carry file:line.
- Reports carry `workspace` and `environment`; text output prints the scope first and a per-target summary last (`3 targets: 2 scanned, 1 failed (prod-db).`). Exit 3 only when no target was reachable.
- Precedence: flags > workspace file > user config > defaults. (`CAUSEWALK_*` environment variables: planned.)
- Schema documented in `docs/config.md` and validated with clear errors (line numbers).

## 12. Repository layout

```
causewalk/
├── cmd/causewalk/          # main.go only
├── internal/
│   ├── cli/                  # cobra commands → engine
│   ├── engine/               # orchestration facade
│   ├── model/                # core types, JSON schema
│   ├── connection/           # local, ssh, dockerctx, command allowlist, OS keyring (sshtest/: in-process SSH server for tests)
│   ├── discovery/            # provider registry, type classification
│   ├── providers/
│   │   ├── docker/
│   │   ├── linux/
│   │   ├── postgres/
│   │   ├── redis/
│   │   ├── endpoint/         # declared services: TCP and HTTP checks
│   │   └── nginx/
│   ├── graph/
│   ├── diagnostics/          # rule loader, matcher, correlation, recommendation
│   ├── snapshot/
│   ├── security/             # redaction
│   ├── config/               # user config file (saved targets, declared services, trusted plugins)
│   ├── plugin/               # external plugins: manifest, trust, JSON-RPC host, broker (§15)
│   ├── report/               # text / json / markdown renderers
│   ├── tui/
│   └── mcp/
├── pkg/sdk/                  # public plugin API, protocol version 1 (§15)
├── examples/plugins/         # example plugins built against pkg/sdk
├── rules/builtin/<provider>/  # built-in YAML rules, embedded via go:embed (package rules)
├── testdata/
│   ├── scenarios/            # recorded observations + expected findings (golden)
│   ├── compose/              # docker-compose stacks that reproduce failures (e2e)
│   └── redaction/
├── docs/                     # user documentation; also the content of the documentation site
├── site/                     # Hugo site (own go.mod for the Hextra theme); content generated by tools/docsite
├── tools/docsite/            # docs/ + rule catalogue → site/content; link checker for the built site
├── AGENTS.md  ARCHITECTURE.md  PRD.md  ROADMAP.md
├── CONTRIBUTING.md  README.md  LICENSE (Apache-2.0)
├── Makefile  .golangci.yml  .goreleaser.yaml
└── go.mod
```

## 13. Key dependencies

| Purpose | Library |
|---|---|
| CLI | `github.com/spf13/cobra` |
| TUI | `charm.land/bubbletea/v2`, `charm.land/lipgloss/v2`, `github.com/charmbracelet/x/ansi` (ANSI-aware wrap/truncate; already a Bubble Tea dependency). `bubbles` is not needed yet: the pager and spinner are a few lines each |
| Docker | Own minimal GET-only Engine API client (`internal/providers/docker/client.go`), see ADR-008 |
| SSH | `golang.org/x/crypto/ssh`, `.../knownhosts`, `.../agent`; `github.com/kevinburke/ssh_config` |
| Postgres | `github.com/jackc/pgx/v5` (protocol, SCRAM/MD5 auth, TLS; dials through `connection.Dialer`) |
| Redis | own minimal RESP2 client (`internal/providers/redis/resp.go`), see ADR-010 |
| Keyring | `github.com/zalando/go-keyring` |
| MCP | `github.com/modelcontextprotocol/go-sdk` |
| YAML | `gopkg.in/yaml.v3` (or `github.com/goccy/go-yaml` for line-numbered errors) |
| Release | GoReleaser, Homebrew tap |

Keep the dependency list short; every new dependency needs a reason in the PR.

## 14. Testing strategy

| Layer | Approach |
|---|---|
| Unit | Table-driven tests per package. Diagnostics tested on in-memory observations. |
| **Scenario** | `testdata/scenarios/<rule-id>/<case>/scenario.yaml`: services with state, logs (times relative to `collected_at`) and events, plus the expected findings of that rule (empty = negative case). Diagnostics run offline; only the scenario's own rule is compared, so new rules never break old scenarios. The test fails if a built-in rule lacks a positive or a negative case. |
| Connection | SSH tested against an in-process `x/crypto/ssh` server; allowlist fuzzed. |
| E2E (opt-in, `-tags e2e`) | `testdata/compose/<scenario>/docker-compose.yml` reproduces a real failure (corrupt AOF, OOM, port conflict); `causewalk diagnose -o json` asserted. Runs in CI on Linux. |
| Redaction | Corpus of secrets must never appear in any output format. |

`causewalk scan --record DIR` writes raw observations for turning real incidents into scenarios (after redaction).

## 15. External plugins (M4.1)

A plugin is a separate program that adds checks for a technology Causewalk does not know (Kafka, RabbitMQ, memcached…) without a fork. It is written against `pkg/sdk` (Go) or speaks the protocol below in any language.

### Install, trust, load

- A plugin is a directory `$XDG_CONFIG_HOME/causewalk/plugins/<name>/` (default `~/.config/causewalk/plugins/`) holding `plugin.yaml` and the executable it names. `<name>` matches `^[a-z][a-z0-9-]{1,30}$` and may not be a built-in provider name; it is the provider name in reports and in a target's `providers:` list.
- **Capabilities are declared, not discovered.** `plugin.yaml` lists everything the plugin may ask the host for:

  ```yaml
  name: memcached
  version: 0.1.0
  description: Connection limits and evictions of memcached containers.
  executable: causewalk-plugin-memcached
  commands: [linux.meminfo]      # allowlisted CommandIDs it may run (§3); none by default
  dial_ports: [11211]            # TCP ports of discovered services it may connect to
  observations: [container.state, container.network]   # built-in kinds it receives
  ```

- **Nothing runs until the user trusts it.** `causewalk plugin trust NAME` shows the manifest and records the SHA-256 of `plugin.yaml` and of the executable in the user config (`plugins:`). It never executes the plugin. `plugin list` shows each plugin as trusted, untrusted or changed; `plugin untrust NAME` removes the record.
- On every run the host re-hashes both files right before starting the process. A mismatch, a missing file, or a plugin directory or file writable by group or others means the plugin is not loaded; each scanned target then gets a `CapabilityGap` (provider = plugin name, check `plugin`) that says why and how to re-trust. The same rule holds in MCP mode: an agent can never cause an untrusted or changed plugin to run.
- Causewalk cannot sandbox a plugin: it runs with the user's privileges. Trust means "I accept this program". The brokered protocol keeps *target* access read-only and auditable; it is not a defence against a malicious binary on the user's machine. Between hashing and exec there is a short window (no portable exec-by-descriptor); the directory permission check is what keeps others out of it.

### Process and protocol

- `internal/connection` spawns the process (invariant §2.3): absolute path, no shell, environment reduced to `PATH`, `HOME`, `LC_ALL=C`, working directory = the plugin directory. Stderr is captured (64 KiB) and logged only with `--debug`, after redaction.
- One process per plugin per target scan. It is killed when the target's timeout or the run's context ends.
- **JSON-RPC 2.0, one JSON object per line** on stdin/stdout; messages ≤ 4 MiB. Both sides send requests: the host calls the plugin, and while an `enrich` call is in flight the plugin may call the host.

| Direction | Method | Params → Result |
|---|---|---|
| host → plugin | `initialize` | `{protocol_version: 1, causewalk_version}` → `{name, version, protocol_version}`; name and protocol must match |
| host → plugin | `enrich` | `{target: {name, connection}, services, observations, window_seconds, log_tail}` → `{observations: [{service, kind, at, data}], gaps: [{service, check, reason}]}` |
| host → plugin | `shutdown` | `{}` → `{}`; the host then closes stdin |
| plugin → host | `host.run` | `{command, args}` → `{stdout, stderr, exit_code, truncated}` (bytes base64); only CommandIDs in `commands:`, argv from the allowlist |
| plugin → host | `host.dial` | `{service, port}` → `{stream}`; only ports in `dial_ports:`, only services of this target with a known address (container addresses as for the postgres/redis enrichers, or a declared service's address with that port); at most 8 open streams |
| plugin → host | `host.send` / `host.recv` / `host.close` | `{stream, data}` → `{}` · `{stream, max ≤ 64 KiB, timeout_ms ≤ 30000}` → `{data, eof}` · `{stream}` → `{}` |

- The plugin receives only the services of the target and the observations of the kinds it declared, already redacted. It never sees credentials, the SSH connection or the Docker socket.
- Host calls outside an `enrich` call are refused. The host answers each call with a JSON-RPC error on refusal, so the plugin can report a gap.

### What a plugin returns

- **Observations** with kind `<name>.<kind>` (e.g. `memcached.stats`), provider = plugin name, about a service of the target (or the host when `service` is empty). They are redacted like every observation and appear in JSON reports, MCP and snapshots.
- **Findings as data.** A plugin's diagnosis is an observation of kind `plugin.finding` (payload `sdk.Finding`: `rule_id`, `title`, `severity`, `confidence`, `role`, `evidence`, `recommendation`, `verification`). The built-in detector `plugin.findings` (pure, `internal/plugin/detector.go`) turns them into findings: `rule_id` must start with `<provider>.`, enums must be valid, the service must exist, at most 5 evidence items and 10 steps, texts capped. Invalid candidates are dropped. Correlation then treats them like any other finding. Because findings are data, recorded scenarios and snapshots replay them without running the plugin, and diagnostics stay pure (§2.4).
- **Gaps** with the plugin as provider.
- A plugin does not discover new services in protocol version 1; it enriches what the built-in providers found. `// TODO(design)`: service discovery by plugins (needs a service kind namespace and graph rules).

### Packages

- `pkg/sdk`: the public Go API for plugin authors: protocol types, `sdk.Serve(Plugin)` (the stdio loop), `sdk.Host` (`Run`, `Dial` returning a `net.Conn` over `host.send`/`host.recv`), helpers for findings. It imports nothing from `internal/`. Protocol version 1 is stable: fields may be added, never renamed or removed.
- `internal/plugin`: manifest parsing, the plugin directory scan, trust checks, the JSON-RPC client, the broker that answers `host.*` with the target's `connection.Conn`, the `discovery.Provider` + `Enricher` adapter, and the `plugin.findings` detector.
- `examples/plugins/memcached`: a working plugin, used by the integration test that builds it and runs it through the host.

### Community rule repositories (M4.2)

A rule repository is a directory of YAML rules, usually a git clone, with the rules under `rules/` (any depth, `*.yaml`/`*.yml`, the format of §7.1). Rules are data, not code, but their suggested steps show commands to the user, so they are trusted like plugins:

- **Causewalk never fetches.** The user clones or updates the repository (`git clone`, `git pull`); `causewalk rules add PATH [--name NAME]` registers it. No new network destination (invariant §2.8).
- **Pinned by content.** `rules add` parses every rule (strict, as for built-in rules), shows the rules, their severities and every command their steps show, asks for confirmation, and records in the user config (`rule_repos:`) the path, the git commit (read from `.git`, informational), a digest over all rule files, and each rule's file digest. Each file is read once, then hashed and parsed from the same bytes, so what was checked is what is loaded.
- **Re-checked on every run.** A repository whose rule files changed, moved or disappeared is not loaded until `causewalk rules trust NAME`, which shows the rules added, removed and changed since the last trust. Every report then has a "Not checked" line per target (provider `rules`, check `rule-repo`) saying so; the MCP server behaves the same.
- **No shadowing.** A rule ID that a built-in rule or detector, or an already registered repository, uses makes the whole repository refuse to load (and `rules add` fail): a community rule can never replace a built-in one.
- **Visible origin.** Findings carry `origin` (`community:NAME`, and `plugin:NAME` for plugin findings; empty for built-in rules), shown next to the title in text and Markdown, and in `rules list`.
- `// TODO(design)`: signatures (e.g. `ssh-keygen -Y` over the digest) and running a repository's own scenarios before trusting it.

Code: `internal/rulerepo` (read, digest, compare with the trusted record), `cli` (`rules add|trust|remove`, loading trusted repositories into the diagnostics engine in `prepare`).

## 16. Architecture decisions (ADR log)

| # | Decision | Status |
|---|---|---|
| 001 | Go, single static binary | Accepted |
| 002 | Agentless: SSH + Docker API only | Accepted |
| 003 | Deterministic rule engine; AI only via MCP | Accepted |
| 004 | Providers compiled in until v0.4 | Accepted |
| 005 | Diagnostics are pure functions over observations | Accepted |
| 006 | Remote Docker via SSH socket forwarding, `docker system dial-stdio` fallback (same API client either way; no CLI output parsing) | Accepted |
| 007 | Read-only; no mutating actions in MVP | Accepted |
| 008 | Own GET-only Docker API client instead of the official SDK: read-only by construction, tiny dependency tree, dials through any `connection.Dialer` (SSH later). API version negotiated from `/_ping`. Reading files (Nginx config) uses `GET /containers/{id}/archive`, never `exec`. | Accepted |
| 009 | Database checks log in over the network (through the target's dialer) with a role and a keyring password the user configured. A container's own `POSTGRES_PASSWORD` is never used, although it would make the checks zero-config: it is usually the superuser's, and using a secret read from the target without being asked would surprise users. `docker exec psql` is ruled out by ADR-008. | Accepted |
| 010 | Redis is read with an own ~150-line RESP2 client instead of `go-redis`: it sends exactly `AUTH` (if configured), `INFO` and `ACL LOG <n>`, where a library adds `HELLO`, `CLIENT SETINFO` and retries. Replies are size- and depth-limited. Without a configured entry it connects without a password (Redis's default); a server that requires one becomes a gap. | Accepted |
| 011 | Kubernetes is read with the user's `kubectl` (allowlisted `get` and `logs`, explicit `--context`) instead of `client-go`: no large dependency tree, and kubeconfig authentication (OIDC, EKS/GKE/AKS exec plugins) works exactly as in the user's shell, which is why kubectl alone receives HOME, KUBECONFIG and cloud credential variables. | Accepted |

Full ADRs go in `docs/adr/NNN-title.md` when a decision needs more than one line.
