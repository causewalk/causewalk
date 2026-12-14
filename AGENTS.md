# AGENTS.md

Instructions for AI coding agents (Claude Code, Codex, …) and humans working on Causewalk.
Read this file first, then [ARCHITECTURE.md](ARCHITECTURE.md). Product intent is in [PRD.md](PRD.md); what to build next is in [ROADMAP.md](ROADMAP.md).

## 1. What this project is

Causewalk is a **local-first, agentless, read-only infrastructure diagnostic engine** written in Go. It discovers services (Docker, Linux, Postgres, Redis…), builds a dependency graph, and runs a deterministic rule + correlation engine to find the **root cause** of failures. It has three frontends — CLI, TUI, MCP — over one core engine.

## 2. Non-negotiable invariants

Breaking any of these is a blocker in review. If a task seems to require breaking one, stop and ask.

1. **Read-only.** No code path may start, stop, restart, delete, exec-write or modify anything on a target. The Docker client wrapper exposes read methods only.
2. **No arbitrary command execution.** Remote/local commands are added only to the allowlist in `internal/connection/commands.go`, as argv (never a shell string). MCP tools never accept a command.
3. **Only `internal/connection` touches the network or spawns processes.** Providers use `connection.Executor` / `connection.Dialer`.
4. **Diagnostics are pure.** `internal/diagnostics` and every `Detector` take observations + graph and return findings. No I/O, no clock reads (time comes from observations), no randomness.
5. **Redaction before output.** Observations are redacted inside the engine before reaching any renderer, snapshot or MCP response. Never log raw observations.
6. **Frontends hold no business logic.** `cli`, `tui`, `mcp` call `engine` and format results.
7. **Partial failure is normal.** A failed target/command produces a `CapabilityGap` or `TargetError`, never a panic or an aborted run.
8. **No telemetry, no outbound calls** other than to user-configured targets.
9. **SSH host keys are verified** against `known_hosts`. Never add `InsecureIgnoreHostKey`, not even in tests outside `_test.go` helpers.
10. **Findings are candidates.** Never phrase output as certainty; always attach evidence and confidence.

## 3. Commands

```bash
make build        # go build -o bin/causewalk ./cmd/causewalk
make test         # go test ./... (unit + scenario/golden tests)
make lint         # golangci-lint run
make rules        # validate all rules/ YAML against the schema
make e2e          # go test -tags e2e ./test/e2e/... (needs Docker; slow)
make golden       # regenerate golden files: UPDATE_GOLDEN=1 go test ./...
```

Before you say a task is done: `make lint test rules` must pass. Run `make e2e` if you touched `connection`, `providers/docker` or anything in `testdata/compose/`.

## 4. Repository map

| Path | What lives there |
|---|---|
| `cmd/causewalk/` | `main.go` only |
| `internal/model/` | Core types; the JSON output schema. No internal imports. |
| `internal/connection/` | local / ssh / docker-context connections, command allowlist, OS keyring; `sshtest/` in-process SSH server |
| `internal/config/` | User config file (saved targets) |
| `internal/providers/<name>/` | One provider per technology |
| `internal/rulerepo/` | Community rule repositories: read, digest, compare with the trusted record (no network) |
| `internal/plugin/` | External plugins: manifest, trust, JSON-RPC host, broker, `plugin.findings` detector |
| `pkg/sdk/` | Public plugin API (protocol v1, stable: add fields, never rename or remove) |
| `examples/plugins/` | Example plugins built against `pkg/sdk` |
| `tools/docsite/` | Generates the documentation site's content from `docs/` and the built-in rules; checks its links |
| `site/` | Hugo documentation site (`make site`); only `hugo.yaml` and `content/_index.md` are hand-written |
| `internal/discovery/` | Provider registry, image → service type table |
| `internal/graph/` | Dependency graph, edge inference helpers, exporters |
| `internal/diagnostics/` | Rule loader/matcher, correlation, recommendations |
| `internal/engine/` | Orchestration facade used by all frontends |
| `internal/snapshot/` | Snapshot store and semantic diff |
| `internal/security/` | Redaction |
| `internal/report/` | text / json / markdown renderers |
| `internal/cli/`, `internal/tui/`, `internal/mcp/` | Frontends |
| `rules/` | Built-in YAML rules (embedded with `go:embed`) |
| `testdata/scenarios/` | Recorded observations + expected findings |
| `testdata/compose/` | Reproducible broken stacks for e2e |

## 5. Code conventions

- Go ≥ 1.26, `gofmt`/`goimports`, `golangci-lint` config in repo is the source of truth.
- Every I/O function takes `context.Context` first and respects cancellation and timeouts.
- Errors: wrap with `fmt.Errorf("collect docker logs for %s: %w", id, err)`. No `panic` outside `main` and tests.
- Logging: `log/slog`, to stderr, off by default (`--debug` enables). Never log secrets or raw observation payloads.
- No global mutable state; providers register in an explicit registry built in `engine`.
- Keep packages small and dependencies minimal. A new third-party dependency needs a one-line justification in the PR description.
- Public JSON field names are `snake_case` and part of the schema; changing one is a breaking change — bump `schema_version` and note it in the changelog.
- Tests are table-driven; use `t.Parallel()` where safe; no sleeping in unit tests.

## 6. How to add a diagnostic rule (most common task)

1. Prefer YAML. Create `rules/builtin/<provider>/<name>.yaml`; `id` is `<provider>.<kebab-name>` and must be unique. `causewalk rules validate <file>` checks it.
2. Use only supported matchers (ARCHITECTURE §7.1). If you need more logic, write a Go `Detector` in `internal/providers/<name>/detectors.go` (add it to that package's `Detectors()`) instead of extending the DSL ad hoc. Detectors need scenarios too.
3. Set `role: cause | symptom | either` correctly — correlation depends on it.
4. Recommendations must be **safe and ordered**: backup before any data-touching step; no destructive command without a preceding backup/verify step; mark commands clearly as "run manually".
5. Add scenarios in `testdata/scenarios/<rule-id>/<case>/scenario.yaml` (see `redis.aof-corruption` for the format):
   - at least one positive case (`expect:` lists the findings: service, severity, confidence)
   - at least one negative case (`expect: []`) with similar but harmless data
   Use real log lines (redacted) from the technology's actual output where possible; cite the source in `source:`.
   History (restart loops, past OOMs) must come from `state`, not `events`: dockerd's event buffer often covers only minutes.
6. `make rules test`.

## 7. How to add a provider

1. Create `internal/providers/<name>/`. Implement `Provider` and only the optional interfaces you need (`Discoverer`, `Collector`, `EdgeInferrer`, `Detector`).
2. Any command you need goes into the allowlist with a `CommandID`, argv, and a comment on why it is read-only.
3. Define typed observation payloads in `internal/model/observations.go` (or provider-local types registered there).
4. Report missing permissions as `CapabilityGap`, with an actionable `Reason`.
5. Register it in the engine registry; add it to the provider table in ARCHITECTURE §4.
6. Add unit tests with a fake `connection.Conn` defined in the test (see `internal/providers/kubernetes/provider_test.go`) and at least one scenario.

## 8. How to work on a roadmap milestone

1. Pick a milestone from ROADMAP.md; restate its acceptance criteria in your plan.
2. Keep the change scoped to that milestone. Don't "while I'm here" refactor unrelated packages.
3. If the design in ARCHITECTURE.md is wrong or incomplete, update the doc **in the same change** and explain why.
4. Tick the milestone checkbox in ROADMAP.md only when its acceptance criteria pass.

## 9. Testing expectations

- New logic → unit tests. New rule → positive + negative scenario. New output field → golden update.
- Redaction changes → extend `testdata/redaction/` corpus; the test asserts no corpus secret appears in **any** output format.
- Do not hit real remote hosts in tests. SSH is tested against the in-process test server; Docker against fakes or the opt-in e2e suite.
- Golden files are regenerated only with `make golden`, and the diff must be reviewed — never blindly accept.

## 10. Security checklist for every PR

- [ ] No new mutating API calls or commands.
- [ ] New commands are in the allowlist, argv-only, documented.
- [ ] Any new output path goes through redaction.
- [ ] No secrets, hostnames or IPs from real environments in code, tests or fixtures.
- [ ] No new network destinations besides configured targets.

## 11. Commits & PRs

- Conventional commits: `feat(docker): detect port conflicts`, `fix(ssh): honour ProxyJump`, `docs: …`, `rule(redis): aof corruption`.
- One logical change per PR; link the ROADMAP milestone (e.g. `M1.7`).
- PR description: what, why, how tested, any invariant touched.

## 12. When unsure

- Behaviour question → PRD.md. Structure question → ARCHITECTURE.md. Priority question → ROADMAP.md.
- If they don't answer it, leave a `// TODO(design): …` and ask in the PR instead of guessing on anything that affects safety, the JSON schema, or the rule format.
