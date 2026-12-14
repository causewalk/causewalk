# Writing a provider

A provider teaches Causewalk one technology: how to find its services, what to read about them, and which detectors run on what it read. Docker, Linux, PostgreSQL, Redis, Kubernetes and declared endpoints are providers in `internal/providers/<name>/`.

Providers are compiled into Causewalk and contributed by pull request. To support a technology without changing Causewalk, write a [plugin](plugins.md) instead; to recognise a new failure from data Causewalk already collects, [write a rule](rule-authoring.md).

## The rules every provider follows

These are not style preferences; a pull request that breaks one is not merged.

- **Read-only.** No code path may start, stop, restart, delete or change anything on a target.
- **No network or processes of its own.** A provider talks to the target only through the `connection.Conn` it is given: `Run` for allowlisted commands and `DialContext` for TCP. Only `internal/connection` opens sockets or starts processes.
- **Commands come from the allowlist.** A command is a `CommandID` with an argv template in `internal/connection/commands.go`, never a shell string, with a pattern for every argument and a comment saying why it is read-only.
- **Partial failure is normal.** Missing permissions, a missing program or a forbidden resource become a `CapabilityGap` with a reason that says how to fix it; only "should apply but cannot connect" is an error. A provider never aborts the scan of other services.
- **Secrets stay out.** Passwords come from the OS keyring (`keyring://NAME`) through `connection.Secrets`; observations are redacted by the engine before any output, and you never log raw observations.

## The interfaces

A provider implements `discovery.Provider` and only the optional interfaces it needs (`internal/discovery/provider.go`):

| Interface | Method | For |
|---|---|---|
| `Provider` | `Name()`, `Applies(ctx, target, conn)` | whether the technology is there (a socket answers, a command exists) |
| `Discoverer` | `Discover(ctx, target, conn)` | services it finds itself (containers, systemd units, Kubernetes workloads) |
| `Collector` | `Collect(ctx, target, conn, services, opts)` | observations about its own services, bounded by `opts.Window` and `opts.LogTail` |
| `Enricher` | `Enrich(ctx, target, conn, services, observations, opts)` | measuring services another provider found (PostgreSQL measures the `postgres` containers Docker discovered) |

Every method takes a `context.Context` first and must respect its deadline: a slow target never holds up the others. Bound everything you read (lines, bytes, items, concurrency).

Dependency edges are not drawn by the provider. It records what it saw (an environment variable naming a host, an upstream in a config, an open TCP connection) in an observation, and `graph.Infer` in `internal/graph` turns that into edges with a confidence and the evidence.

## Step by step

1. **Observation types.** Define the typed payload in `internal/model` (e.g. `model.RedisStatus` with kind `redis.status`), with `snake_case` JSON fields: they are part of the public report schema. Add the type to the schema test and regenerate `docs/schema/report.schema.json` with the golden files.
2. **Commands.** If you run anything on the target, add a `CommandID` to the allowlist with its argv and argument patterns, and extend the allowlist test. Network protocols (PostgreSQL, Redis) go through `conn.DialContext` instead, with a client that sends only read-only requests.
3. **The provider.** Create `internal/providers/<name>/` with the provider type and a constructor that takes what it needs (`now func() time.Time` for timestamps, `connection.Secrets` for passwords). Report gaps with actionable reasons.
4. **Decoding.** Add the observation to `diagnostics.Snapshot` (`internal/diagnostics/engine.go`) so detectors receive it decoded.
5. **Detectors.** Write them in `detectors.go` and return them from `Detectors()`; see [Go detectors](rule-authoring.md#when-yaml-is-not-enough-go-detectors). Add a scenario field for the new observation in `internal/diagnostics/scenario_test.go` and write positive and negative scenarios.
6. **Registration.** Add the provider where the CLI builds the provider list (`internal/cli/scan.go`) and its detectors to `builtinDetectors` (`internal/cli/rules.go`), and its name to the `providers:` values the workspace file accepts (`internal/config`).
7. **Documentation.** A page in `docs/` saying what is read, what it needs (roles, permissions) and what it never does; a row in the provider table of ARCHITECTURE §4.

## Testing

- Unit tests run the provider against a fake `connection.Conn` defined in the test: a `Run` that returns recorded command output and, for network protocols, a `DialContext` that connects to an in-process fake server. `internal/providers/kubernetes/provider_test.go` and `internal/providers/redis/provider_test.go` show both. Tests never reach real hosts.
- Record real output from the technology for fixtures, with hostnames, addresses and secrets replaced.
- Cover the failure paths: program missing, permission denied, truncated output, timeouts. Each should end in a gap or a target error, not a panic.
- Scenarios test the detectors on recorded observations; a correlation scenario shows how the new findings link to others.
- `make check` must pass. If you touched `internal/connection`, also run `make e2e` (needs Docker).

ARCHITECTURE.md describes the engine, the graph and correlation in more depth, and AGENTS.md has the full checklist for contributions.
