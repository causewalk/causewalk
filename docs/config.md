# Configuration

Causewalk needs no configuration for the local Docker host. To scan other machines you can name them on the command line (`-t deploy@10.0.0.5`), save them (`causewalk target add`), or describe a whole infrastructure in a workspace file.

## Saved targets

`causewalk target add NAME --ssh DESTINATION` stores a target in `$XDG_CONFIG_HOME/causewalk/config.yaml` (default `~/.config/causewalk/config.yaml`, mode 0600). It holds names and destinations, never secrets. `causewalk target list` shows them, and the environments of the workspace file if there is one.

### Importing Docker contexts

`causewalk target import docker-contexts` saves every context of the docker CLI as a target named after it. It reads `$DOCKER_CONFIG` (default `~/.docker`) and runs nothing. `--dry-run` shows the result without saving.

| Context endpoint | Saved as |
|---|---|
| `unix://…` (Docker Desktop, Colima, OrbStack, Rancher Desktop) | `docker-context` target |
| `ssh://user@host[:port]` | `ssh` target; it uses your ssh-agent, keys, `~/.ssh/config` and `known_hosts` like any SSH target |
| `tcp://`, `npipe://`, no docker endpoint | skipped (not supported yet) |

- Existing targets are never overwritten. A name that is already taken by a different target is reported, so you can rename or remove it first.
- Characters not allowed in target names become `-` (`team+feature` → `team-feature`).
- The built-in `default` context is this machine: scan it with no `-t` (or `-t local`).

`--context NAME` works on `scan`, `diagnose`, `graph`, `tui`, `snapshot create` and `diff`. A context that points at `ssh://`, whether chosen with `--context`, saved as a `docker-context` target or named in `causewalk.yaml` as `context:`, is scanned over Causewalk's own SSH connection (host keys verified) under the context's name.

## Workspace file: `causewalk.yaml`

A workspace groups targets into environments, so one command checks all of them:

```yaml
workspace: shop                # name, shown in reports

settings:                      # optional
  timeout: 20s                 # per target: connect, discover and collect (1s–10m, default 10s)
  concurrency: 4               # targets scanned at the same time (1–32, default 4)

environments:
  production:
    targets:
      - name: prod-app
        ssh: deploy@10.0.0.5     # user@host[:port] or an ~/.ssh/config alias
      - name: prod-db
        ssh: prod-db
        providers: [linux]       # optional: only these providers (docker, linux, postgres, redis, endpoint, kubernetes)
      - prod-cache               # just a name: a saved target, an ~/.ssh/config alias or user@host
  development:
    targets:
      - local: true              # this machine, named "local"
      - name: colima
        context: colima          # a Docker context on this machine
```

Each target is either a name or a definition with exactly one of `ssh`, `context` or `local: true`. A definition needs a `name`, unique within its environment; the name appears in service IDs (`prod-app/container/shop-redis-1`) and in reports.

Use it with any command that scans:

```bash
causewalk diagnose --env production
causewalk scan -e development -o json
causewalk graph --env production -o mermaid
causewalk tui --env production
causewalk diagnose -t prod-db          # one target of the workspace
```

A target can also say how to log in to its PostgreSQL containers (`postgres:` with `service`, `user`, `password: keyring://NAME`, …), in `causewalk.yaml` or in a saved target in `config.yaml`. See [postgres.md](postgres.md). Redis passwords work the same way with `redis:` entries ([redis.md](redis.md)).

A target with `kubernetes: {context: NAME, namespaces: [...]}` is a Kubernetes cluster read with kubectl where the target runs commands (`local: true` or `ssh:`); `causewalk target add NAME --kube-context NAME` saves one. See [kubernetes.md](kubernetes.md).

Services Causewalk cannot discover (PostgreSQL or Redis installed on the host, HTTP health URLs) go in a target's `services:` list, or are added with `causewalk service add`, which also accepts `-t local` for this machine. See [services.md](services.md).

### Where the file is read from

`--config PATH`, or the first `causewalk.yaml` found in the working directory or a parent directory (like `.git`). The file is **only read when you ask for it**: with `--env`, or with `-t NAME` naming one of its targets. A plain `causewalk scan` always scans this machine, so a workspace file in a parent directory can never make Causewalk connect somewhere on its own.

### What cannot be configured

- Read-only mode and secret redaction are always on; there is no setting to turn them off.
- No passwords, keys or tokens: SSH uses your agent and keys, host keys are checked against `known_hosts`. Database passwords are stored with `causewalk secret set NAME` in the OS keyring and referred to as `keyring://NAME`; a plain password in a config file is an error.

### Errors

The file is validated before anything connects. Errors name the file and line, e.g. `causewalk.yaml:12: environment production, target 2: set exactly one of ssh, context or local: true`. Unknown fields are errors, so typos do not silently change what is scanned.

## Snapshots

`causewalk snapshot create` stores snapshots on this machine only, never on a target:

- `$XDG_DATA_HOME/causewalk/snapshots/` if set, else `~/Library/Application Support/causewalk/snapshots/` on macOS and `~/.local/share/causewalk/snapshots/` elsewhere;
- one directory per workspace (`default` outside a workspace), one gzip-compressed JSON file per snapshot, mode 0600.

They are redacted before they are written and hold no logs. `snapshot list`, `snapshot show NAME`, `snapshot delete NAME` manage them; a name used in two workspaces is written `WORKSPACE/NAME`.

## Partial failure

Targets of an environment are scanned in parallel, at most `settings.concurrency` at a time, each with its own `settings.timeout`. One unreachable target never stops the others: it is listed with what failed, and the text output ends with a line like `3 targets: 2 scanned, 1 failed (prod-db).` Exit code 3 is used only when no target could be reached at all; otherwise `diagnose` exits on findings as usual (`--fail-on`).
