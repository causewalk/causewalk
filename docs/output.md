# Output and exit codes

Causewalk's commands print text for people (`-o text`, the default) or JSON for scripts, CI and agents (`-o json`). `diagnose`, `verify` and `diff` also print Markdown (`-o markdown`) for tickets, pull requests and CI job summaries. All come from the same report, and all contain only redacted data.

## Text output

- **Colour** follows `--color auto|always|never` (default `auto`):
  - `auto` colours only when stdout is a terminal. Pipes, files and CI logs get plain text.
  - `NO_COLOR` (any value, see [no-color.org](https://no-color.org)) and `TERM=dumb` turn colour off in `auto` mode.
  - `FORCE_COLOR` or `CLICOLOR_FORCE` turn it on in `auto` mode, e.g. for CI systems that render ANSI.
  - `-o json` never contains colour codes.
- Without colour nothing is lost: severities are spelled out (`CRITICAL`, `ERROR`…) and markers are plain characters (`✓`, `✗`, `!`, `→`).
- Text output is for reading, not parsing. Its layout may change in any release; use `-o json` in scripts.

### `diagnose` sections

1. **Target errors** (`✗`): a target or stage that failed completely.
2. **Likely root cause(s)**: ranked by severity, confidence and number of affected services. Each one shows the service, the impact chain (`redis → backend → nginx`), the evidence (log lines, state, events, dependency facts, with age), suggested steps to run manually, and how to verify the fix.
3. **Explained by other findings**: symptoms linked to a cause, each with a `why:` line that explains the link (dependency edge, its source and confidence, timing).
4. **Problems with no visible cause**: findings nothing explains, including symptoms whose cause Causewalk cannot see.
5. **Summary** and the reminder that findings are candidates. With several targets, or when one failed, a line like `3 targets: 2 scanned, 1 failed (prod-db).` follows (`scan` and `graph` print it too).
6. **Not checked**: what Causewalk could not look at (capability gaps), merged when identical, e.g. `! prod/docker container.logs: permission denied (×40)`. A missing finding means nothing for something that was not checked.

`--min-severity` hides findings below a severity in text and Markdown output (they are counted in the summary; JSON always has all of them).

## Markdown output

`causewalk diagnose -o markdown > diagnosis.md` (and `verify -o markdown`) writes the same sections as the text output, for pasting into a ticket or pull request or appending to a CI job summary:

- A header line with the report time, workspace, environment, targets, number of services and rules, and the Causewalk version; then the summary and the reminder that findings are candidates.
- Each root-cause candidate and unexplained finding as a heading with confidence, service and impact chain, the evidence in a code block, suggested steps as a numbered list with commands in `sh` blocks (to run manually), and how to verify.
- Findings explained by others as a table, with the `why` lines in a collapsed `<details>` block.
- Target errors and the merged "Not checked" gaps.

Times are absolute (`2026-12-09 09:54:00 UTC`), not "6m ago", because the report is read later. No colour codes. Text from targets (names, messages, log lines) is escaped or put in code spans and blocks, so a log line cannot add links, images or HTML to the rendered page. The layout may change between releases, like the text output; parse `-o json`.

### `graph` output

`causewalk graph` prints, per target, each service with what it depends on, the highest confidence of the link and all its sources; `--evidence` adds why. `-o tree` draws the same graph as trees in the terminal: each entry point (a service nothing depends on, such as a proxy or UI) with what it depends on below it, recursively; a service reached again is expanded once and marked `↑ above`, a cycle `↺`. In the TUI the dependency map (`m`) is this tree, with each service's severity marker and the likely root cause named, so a failure can be followed down the chain. `-o dot` is Graphviz (`dot -Tsvg`), `-o mermaid` a Mermaid flowchart for Markdown; both leave out services without dependencies and draw high-confidence links solid, others dashed or dotted. `-o json` is the report below, with `edges`.

## JSON output

`-o json` prints one report object. Its schema is [docs/schema/report.schema.json](schema/report.schema.json) (JSON Schema 2020-12). The schema is generated from the Go types in `internal/model`, and a test fails if it drifts from the code.

| Field | Content |
|---|---|
| `schema_version` | Version of the JSON format (currently `1`). Reject versions you do not know. |
| `causewalk_version`, `generated_at`, `targets` | Run metadata. |
| `workspace`, `environment` | Set when targets came from `causewalk.yaml` (`--env`, or `-t` naming a workspace target). See [config.md](config.md). |
| `services` | Discovered services. `id` is `<target>/<kind>/<name>` and stable across runs. `kind` is `container`, `host` (a Linux machine; host-level findings attach to it), `systemd` (a failed unit; the real unit name is in `meta.unit`), `endpoint` (a declared service) or `workload` (a Kubernetes workload, named `<namespace>.<name>`; `meta` has `namespace`, `workload_kind` and `context`). |
| `edges` | Dependencies (`from` depends on `to`) with `source`, `confidence` and `evidence` (`diagnose` and `graph`). Sources: `user`, `label`, `compose_depends_on`, `nginx_upstream` (high); `env_var`, `tcp_observed` (medium); `network` (low, `graph --weak` only). Several edges between the same pair are all listed. |
| `observations` | Collected data; `kind` names the payload type of `data` (see below). |
| `findings` | Detected problems (`diagnose` only). Sorted most severe first. |
| `gaps` | Capability gaps: what could not be checked and why; `service` is set when a gap concerns one service only (e.g. its logs could not be read). |
| `errors` | Targets or stages that failed. |

Observation kinds:

| `kind` | `data` |
|---|---|
| `docker.engine` | Docker daemon: host, context, version, API version, platform. |
| `k8s.workload` | A Kubernetes workload: kind, desired/ready/available/updated replicas, conditions, pods with container states, restarts, last terminations and memory limits, the window's events, and `dependencies` resolved through Services. Pod logs are `container.logs` of the workload. See [kubernetes.md](kubernetes.md). |
| `plugin.finding` | A finding an external plugin reports as data (`pkg/sdk` `Finding`); the `plugin.findings` detector turns valid ones into findings with the plugin's rule ID. Plugins' own observations have kinds `NAME.<kind>` and the plugin as provider. See [plugins.md](plugins.md). |
| `container.state` | State, exit code, restart count/policy, OOM flag, health with failing streak and last probe output, ports, start error. |
| `container.logs` | Recent log lines (bounded by `--since` and `--log-lines`), redacted. |
| `container.events` | Lifecycle events. `since` is the real coverage start; dockerd keeps only its last 256 events, so on busy hosts this is minutes, not the whole window. |
| `container.network` | Network mode, networks with IP, gateway and aliases, exposed TCP ports, and `references`: hosts the container is configured to reach (`kind` `env` with the variable name, or `nginx` with the directive and file), with scheme and port. Environment values themselves are never included. |
| `container.connections` | TCP sockets of the container's network namespace at scan time: `listening` ports and `established` connections (`local`, `remote`, at most 500). Only on Linux Docker hosts whose `/proc` Causewalk can read; otherwise a gap says why. |
| `host.facts` | Linux host: OS, kernel, CPUs, uptime, load, memory and swap, pressure stall information, real filesystems with space and inodes, listening TCP ports, failed systemd units. A missing section was not collected; a gap says why. `failed_units` is `[]` when none failed and `null` when systemd was not queried. |
| `host.journal` | Error-level journal entries in the window (at most 200), redacted. `partial` means the SSH user may only read its own entries. |

Findings:

- `id` is deterministic (`f_` + hash of rule and services), so the same problem keeps its ID across runs.
- `role` is `cause`, `symptom` or `either`.
- `root_cause` is set by correlation.
- `origin` is set when the rule is not built in: `community:NAME` for a trusted rule repository ([rule-repos.md](rule-repos.md)), `plugin:NAME` for a plugin's finding ([plugins.md](plugins.md)).
- `caused_by` and `impacts` are lists of finding IDs.
- `links` describes each `caused_by` link, strongest first:
  - `cause` is the ID of the finding that likely explains this one.
  - `kind` is `same_service` (a `role: cause` finding on the same service), `dependency` (a failing dependency, along `edge`) or `host` (a problem on the target's host that began at most 10 minutes earlier; only for findings nothing else explains).
  - `confidence` is the weakest of three things: the cause finding's confidence, the edge's confidence, and what the timing supports. Timing supports `high` when both sides have log/event times less than 10 minutes apart, and `medium` when they are further apart or have no timestamps.
  - `lag_seconds` is how long after the cause this finding began. It can be negative by up to 60 s (clock skew), and is left out when either side has no timestamps.
  - `reason` explains the link in plain language and names the factor that limited its confidence.
- `link_reasons` repeats the `links[].reason` texts in the same order (kept for compatibility).
- `evidence[].source` is `logs`, `state`, `events`, `graph` or `metrics` (host measurements). Only `logs` and `events` times say when something happened; other evidence is stamped with the collection time.
- `recommendation` and `verification` are steps with optional `command`s. Causewalk never runs them.

### Compatibility

- **Adding** a field or an observation kind is not breaking. Ignore what you do not know.
- **Renaming, removing or changing the meaning** of a field bumps `schema_version` and is listed in the changelog.

## Snapshots and diff

`causewalk snapshot create --name NAME` saves the redacted `diagnose` report (without logs, events or journal) with an extra `container.config` observation per container: image and image ID, command, environment (secret values `****`), memory/CPU/pids limits, JVM heap, mounts and health check. `snapshot show NAME -o json` prints the stored report in the schema above. See [config.md](config.md#snapshots) for where files are kept.

`causewalk diff A B` (or `diff A`, which compares A with a scan made now) prints, per service, what changed:

```
~ shop-backend-1
    image              acme/backend:1.4.0 → acme/backend:1.5.0
    env.REDIS_TIMEOUT  5000 → 1000
    memory_limit       4 GiB → 2 GiB  (halved)
    jvm.max_heap       2 GiB → 1 GiB  (halved)
    health             healthy → unhealthy
    restart_count      0 → 3  (+3 restarts)
+ shop-worker-1  acme/worker:1.0.0
```

followed by host changes, new and resolved findings, and added or removed dependencies. `-o markdown` gives tables for a ticket or pull request; `-o json` gives:

| Field | Meaning |
|---|---|
| `schema_version` | Version of the diff format (1). |
| `from`, `to` | `name`, `created_at`, `workspace`, `targets` of each side (`to.name` is `now` for a live scan). |
| `targets_added`, `targets_removed` | Targets on one side only. |
| `unscanned` | `target`, `side`, `reason`: targets that could not be scanned on one side; they are not compared. |
| `services[]` | `service`, `target`, `name`, `status` (`added`, `removed`, `changed`) and `changes[]`. |
| `hosts[]` | `target` and `changes[]` of host facts. |
| `changes[]` | `field` (`image`, `image_id`, `env.NAME`, `memory_limit`, `cpu_limit`, `jvm.max_heap`, `mount /path`, `port`, `network`, `health`, `restart_count`, `disk /mount`, `failed_unit`, …), `from`, `to` (display strings; empty = absent) and `note` (`halved`, `+3 restarts`, `added`, …). |
| `findings_new`, `findings_resolved` | `rule_id`, `title`, `severity`, `services`. |
| `edges_added`, `edges_removed` | `from`, `to`, `source`, `confidence`. |
| `notes` | What could not be compared, e.g. masked secret values. |

A secret value is `****` on both sides, so a changed password is not reported; the diff notes this.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success. For `diagnose`: no finding at or above `--fail-on`. |
| `1` | `diagnose` found at least one finding at or above `--fail-on` (default `critical`); `diff --exit-code` found changes. |
| `2` | Usage or configuration error: unknown flag or value, invalid rule file (`rules validate`). |
| `3` | Could not connect to any target, so nothing was checked. |
| `4` | Internal error (a bug; please report it). |

Partial failure is not an error: if one of several targets is unreachable, the others are still checked, the failure is listed under `errors`, and the exit code reflects the findings.

Example for CI:

```bash
causewalk diagnose --fail-on error -o json > report.json
```
