# Contributing to Causewalk

Thanks for helping! Causewalk is early, so the most valuable contributions right now are **diagnostic rules with real-world failure scenarios** and feedback on the design docs.

## Before you start

1. Read [AGENTS.md](AGENTS.md). Its invariants (read-only, no arbitrary commands, redaction, pure diagnostics) apply to every contribution, human or AI.
2. Skim [ARCHITECTURE.md](ARCHITECTURE.md) for the part you're touching.
3. For anything bigger than a rule or a bug fix, open an issue first so we can agree on the approach.

## Development setup

Requirements: Go 1.26+, [golangci-lint](https://golangci-lint.run/) v2.11, Docker (only for e2e tests).

```bash
make build   # bin/causewalk
make check   # lint + test + rules: must pass before opening a PR
make e2e     # optional, needs Docker
make site    # optional: documentation site into site/public, needs Hugo >= 0.146
```

The documentation site is generated: pages come from `docs/*.md` and the rule catalogue from the built-in rules, so edit those, not `site/content/`. A new page in `docs/` must be placed in `tools/docsite/docs.go`. `make site-serve` previews it at http://localhost:1313/causewalk/.

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the same checks on every push and pull request: build, vet, `go test -race` (unit, scenario and golden tests) and rule validation on Linux and macOS; golangci-lint, gofmt, `go mod tidy` and `goreleaser check`; the e2e suite on Linux, where Docker is available; and the documentation site build with its link check. Tests must leave the working tree unchanged, so commit regenerated golden files. Actions are pinned to commit SHAs; when bumping one, update the SHA and the version comment together.

## Contributing a diagnostic rule

This is the best first contribution. Follow [AGENTS.md §6](AGENTS.md#6-how-to-add-a-diagnostic-rule-most-common-task):

- One YAML file under `rules/builtin/<provider>/`.
- At least one **positive** and one **negative** scenario under `testdata/scenarios/<rule-id>/<case>/scenario.yaml`.
- Use real (redacted) log lines and note the software version they came from.
- Recommendations must be safe: back up before anything that touches data.

## Pull requests

- Conventional commit titles: `feat(docker): …`, `fix(ssh): …`, `rule(redis): …`, `docs: …`.
- One logical change per PR; reference the roadmap milestone (e.g. `M1.7`) if there is one.
- Describe what changed, why, and how you tested it.
- Never include real hostnames, IPs, credentials or logs from your own infrastructure. Redact everything.

## Reporting security issues

Please do not open public issues for security problems. Until a security policy is published, contact the maintainers privately through the repository's security advisory feature.

## License

By contributing you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
