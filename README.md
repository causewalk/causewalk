# StackDoctor

**Stop guessing. Start diagnosing.**

An open-source infrastructure diagnostic engine for humans and AI agents.

`Agentless` · `Local-first` · `Read-only` · `AI-optional` · `Extensible`

> **Status: pre-alpha.** The design is written down; the code is a skeleton. Nothing below works yet except `stackdoctor version`. See [ROADMAP.md](ROADMAP.md).

---

Your backend returns `503`. The real problem is a Redis container in a restart loop because its AOF file is corrupted. StackDoctor exists to tell you that in seconds instead of hours.

It connects to your laptop or your servers (over the Docker API and SSH, nothing to install on them), discovers the services, works out how they depend on each other, and runs a deterministic rule and correlation engine that separates **cause**, **symptom** and **impact**.

```text
$ stackdoctor diagnose -t production

CRITICAL · Redis AOF corruption                    confidence: high

Evidence
  [redis]   container state: restarting (restarts: 14)
  [redis]   Bad file format reading the append only file
  [backend] Redis connection failed
  [backend] health endpoint returned 503

Impact chain
  redis → backend → 503

Recommended actions
  1. Back up the Redis data volume.
  2. Validate AOF files and manifest.
  3. Review recovery options.
  4. Verify Redis and backend health.

✓ Read-only diagnostic completed. No changes made.
```

*(Target output, not implemented yet.)*

## One engine, three ways to use it

| Surface | Command | For |
|---|---|---|
| CLI | `stackdoctor scan`, `diagnose`, `diff` … | Terminals, scripts, CI/CD |
| TUI | `stackdoctor` | Interactive exploration |
| MCP | `stackdoctor mcp` | Claude, Codex and other agents |

## What it is not

Not a container manager (Portainer, Lazydocker), not a monitoring stack (Grafana, Prometheus, Netdata), not a log viewer (Dozzle). StackDoctor is the diagnostic layer that works alongside them.

## Build from source

```bash
git clone <this repository>
cd stackdoctor
make build
./bin/stackdoctor version
```

Requires Go 1.23+.

## Documentation

- [PRD.md](PRD.md): what we are building and why
- [ARCHITECTURE.md](ARCHITECTURE.md): how it is built
- [ROADMAP.md](ROADMAP.md): milestones
- [AGENTS.md](AGENTS.md): instructions for AI coding agents (and humans)
- [CONTRIBUTING.md](CONTRIBUTING.md): how to contribute

## License

[Apache 2.0](LICENSE)
