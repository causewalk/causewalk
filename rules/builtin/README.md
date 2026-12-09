# Built-in rules

One YAML file per rule, grouped by provider: `builtin/<provider>/<name>.yaml`.
The format is described in [ARCHITECTURE.md §7.1](../../ARCHITECTURE.md) and how to add a rule in [AGENTS.md §6](../../AGENTS.md).
Every rule needs a positive and a negative scenario in `testdata/scenarios/<rule-id>/`.
