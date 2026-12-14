# Writing rules

A rule recognises one failure from what Causewalk collected: log lines, container state, Docker events. Most rules are a short YAML file; checks that need thresholds, the dependency graph or several observations at once are Go detectors. Both are tested against recorded scenarios, so a rule that fires on healthy data fails the build.

Rules you write can live in the Causewalk repository (built-in rules, contributed by pull request) or in a [rule repository](rule-repos.md) of your own, which Causewalk loads after you trust it. The format is the same.

## A rule file

Built-in rules live in `rules/builtin/<provider>/<name>.yaml`; the `id` is `<provider>.<name>` and must be unique. This is the rule for a corrupted Redis append-only file:

```yaml
id: redis.aof-corruption
version: 1
name: Redis AOF corruption
description: >
  Redis cannot load its append-only file (AOF) and exits during startup. With a
  restart policy this becomes a restart loop and every service that depends on
  Redis fails with connection errors.
severity: critical          # info | warning | error | critical
confidence: high            # low | medium | high
role: cause                 # cause | symptom | either
tags: [redis, persistence, data]

match:
  service_type: redis
  all:
    - logs:
        contains_any:
          - "Bad file format reading the append only file"
          - "Unexpected end of file reading the append only file"
  any:
    - state:
        status: restarting
    - state:
        restart_count: { gte: 3 }
    - events:
        action: die
        exit_code: { ne: 0 }

recommendation:
  - Stop the automatic restarts first so nothing touches the data volume while you investigate.
  - Back up the whole Redis data directory (including appendonlydir/) before any repair.
  - text: Check the AOF on the backup copy, not on the original.
    command: redis-check-aof appendonlydir/appendonly.aof.manifest
verification:
  - Redis is running and its health check is healthy for at least 2 minutes.
references:
  - https://redis.io/docs/latest/operate/oss_and_stack/management/persistence/
```

`causewalk rules validate FILE` checks a rule. Parsing is strict: unknown fields, invalid values, regexes that match the empty string and missing recommendations are errors, reported with the line.

## Matching

`match` selects services, then tests conditions on them:

- `service_type` limits the rule to services of these types (a string or a list; `causewalk scan` shows each service's type). `exclude_service_type` skips types a more specific rule covers.
- Every condition in `all` must hold.
- Without `all`, at least one condition in `any` must hold. With `all`, `any` is corroboration: if none of its conditions holds, the finding is still raised with its confidence lowered one level.
- A missing observation (no logs collected, no events) makes a condition false, never true.

Each condition has exactly one of these:

| Condition | Fields |
|---|---|
| `logs` | `contains_any` (list of substrings), `regex` (RE2, a string or a list), `ignore_case`, `within` (a duration before collection), `stream` (`stdout` or `stderr`) |
| `state` | `status`, `health` (only while running), `exit_code`, `restart_count`, `oom_killed`, `running`, `probe_output` (latest health check output) and `error` (Docker's start error); the last two take `contains_any`, `regex` and `ignore_case` like `logs` |
| `events` | `action` (a Docker lifecycle event such as `die`, `oom`, `kill`), `min_count`, `exit_code`, `health` |

Number fields take a number, or an object with `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in: [..]` or `not_in: [..]`.

Prefer exact message text from the technology's source code or real output over broad regexes; quote where the text comes from in the scenario's `source`. A rule that fires on a healthy service costs users more than a rule that misses a rare case.

History such as restart loops and past OOM kills should come from `state` (restart count, last exit), not `events`: Docker keeps only a short event buffer, often a few minutes.

## Role, severity and confidence

`role` decides how correlation treats a finding:

- `cause`: the failure itself (a corrupted file, a full disk, an OOM kill). It is a root-cause candidate and is never explained away by another service's problem.
- `symptom`: a consequence (connection refused, a restart loop, an unhealthy check). When a cause is visible on the same service or along a dependency, the symptom is linked to it; without one it is reported as "no visible cause", not as a root cause.
- `either`: can be both, such as a failing health probe.

`severity` is how bad the failure is when it is real; `confidence` is how sure the match is from this evidence alone. Be conservative with both: a finding is a candidate, and the report says so.

## Recommendations

Steps are shown in order and are never run by Causewalk. They must be safe:

- Read-only investigation comes first.
- A backup or verification step comes before anything that changes data.
- Never give a destructive command (deleting files, truncating, `--fix`) without a backup step before it.
- A step is text, or `{text, command}` when there is one command to run. `<container>` is replaced with the container name of the service the finding is about.

`verification` says how the user knows the problem is gone.

## Scenarios

Every rule needs at least one **positive** scenario (the rule fires) and one **negative** scenario (similar but harmless data, `expect: []`). They live in `testdata/scenarios/<rule-id>/<case>/scenario.yaml`:

```yaml
description: Healthy Redis loading its AOF normally must not be flagged.
source: Normal Redis 7.2 startup log.
collected_at: 2026-12-09T09:00:00Z
services:
  - name: redis
    type: redis
    state: { status: running, running: true, health: healthy, restart_count: 0 }
    logs:
      - { at: -20m, text: "1:M 09 Dec 2026 08:40:00.012 * DB loaded from append only file: 0.004 seconds" }
expect: []
```

`at` is relative to `collected_at`. `expect` lists the findings the scenario must produce (`service`, `severity`, `confidence`), and no others. Scenarios can also hold `events`, `hosts` with facts and journal entries, and provider observations (`postgres`, `redis`, `endpoint`, `kubernetes`); the existing scenarios show each form. Correlation scenarios under `testdata/scenarios/correlation/` add `root_causes` with the expected impact chain.

Use real log lines from the technology (redacted: no hostnames, addresses or secrets from real systems).

## Checking your rule

```bash
causewalk rules validate rules/builtin/redis/aof-corruption.yaml
go test ./internal/diagnostics/ -run TestScenarios
make check   # lint, all tests and rule validation
```

In a rule repository of your own, `causewalk rules validate .` checks the rules; the repository's scenarios are for your own review, since Causewalk does not run them.

## When YAML is not enough: Go detectors

A detector is a Go type in `internal/providers/<name>/detectors.go`, returned by that package's `Detectors()`:

- `Info()` returns the same header as a rule (`id`, `name`, `description`, `severity`, `confidence`, `role`, service types, tags).
- `Detect(*diagnostics.Snapshot) []model.Finding` receives the decoded observations and the dependency graph and returns findings with evidence and steps.

Detectors are pure: no I/O, no clock reads (time comes from the observations), no randomness. They appear in `causewalk rules list` and in the [rule catalogue](../rules/builtin/) like rules, and need scenarios like rules. Thresholds (disk 90% full), graph checks (a dependency is stopped) and measurements from a provider (PostgreSQL connections near the limit) are typical detectors.

See [Writing a provider](provider-authoring.md) if the observations you need are not collected yet.
