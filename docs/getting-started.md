# Getting started

Causewalk reads your infrastructure, works out which service depends on which, and tells you which failure most likely caused the others. It installs nothing on the machines it reads and changes nothing on them: every suggested step is text you run yourself.

## Install

> No release has been published yet; the first two commands work from the first tagged release. Until then, build from source.

```bash
brew install causewalk/tap/causewalk                          # macOS, Linux
go install github.com/causewalk/causewalk/cmd/causewalk@latest # Go 1.26+
```

From source:

```bash
git clone https://github.com/causewalk/causewalk.git
cd causewalk
make build
./bin/causewalk version
```

## Diagnose this machine

With Docker running (Docker Desktop, Colima, OrbStack, Rancher Desktop or a Linux daemon), Causewalk needs no configuration:

```bash
causewalk scan       # what is running, grouped by Compose project
causewalk diagnose   # what is broken, and why
```

`diagnose` reads container state, recent logs (`--since`, default 30 minutes) and Docker events, builds the dependency graph and runs every rule in the [rule catalogue](../rules/builtin/). The report starts with the **likely root cause**: the finding nothing else explains, with its evidence, the services it affects and safe steps in order (a backup before anything that touches data). Findings it explains are listed under it with the reason for each link; findings with no visible cause are listed apart.

Everything is a candidate with a confidence (`low`, `medium`, `high`) and the evidence it rests on. Check before acting.

Other views of the same scan:

```bash
causewalk            # interactive TUI: services, logs, findings
causewalk graph -o tree   # who depends on whom, as trees (-o dot or -o mermaid for diagrams)
causewalk diagnose -o markdown > diagnosis.md   # for a ticket or pull request
```

In the TUI, `l` opens a service's collected logs at the newest lines (times in your local zone) and `F` there follows new lines live, like `docker logs -f` (Docker containers; redacted like everything else). `F` again, or leaving the screen, stops it. `?` lists every key.

## Diagnose a server over SSH

Causewalk connects with your own SSH setup (`~/.ssh/config`, ssh-agent, keys) and verifies the host key against `known_hosts`. On the server it uses the Docker API through the SSH connection and a fixed list of read-only commands; nothing is copied there.

```bash
causewalk diagnose -t deploy@app1.example.com   # or an ~/.ssh/config alias
causewalk target add app1 --ssh deploy@app1.example.com
causewalk diagnose -t app1
```

A server without Docker is still read as a Linux host: disk, inodes, memory and CPU pressure, failed systemd units, kernel OOM kills and I/O errors. The SSH user needs no root; whatever it cannot read is reported as a capability gap that says what is missing.

## Several machines at once

A `causewalk.yaml` workspace groups targets into environments, so one command checks all of them in parallel and correlates across them:

```yaml
workspace: shop
environments:
  production:
    targets:
      - name: app1
        ssh: deploy@app1.example.com
      - name: db1
        ssh: deploy@db1.example.com
```

```bash
causewalk diagnose --env production
```

See [Configuration](config.md) for the format and [Declared services](services.md) for PostgreSQL, Redis and HTTP endpoints that do not run in containers.

## Going further

- [PostgreSQL](postgres.md), [Redis](redis.md) and [Kubernetes](kubernetes.md) checks: what they read and what they need.
- [CI/CD](ci.md): `causewalk verify` waits for a deploy to settle and fails the job if problems remain.
- `causewalk snapshot create --name before`, then `causewalk diff before` after a change: what a deploy changed (image, environment, limits, ports, health). See [Output](output.md).
- [MCP server](mcp.md): let Claude, Codex and other agents diagnose through read-only tools.
- [Writing rules](rule-authoring.md), [rule repositories](rule-repos.md), [plugins](plugins.md) and [providers](provider-authoring.md): teach Causewalk about your own failures and technologies.
