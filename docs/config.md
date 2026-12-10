# Configuration

StackDoctor needs no configuration for the local Docker host. To scan other machines you can name them on the command line (`-t deploy@10.0.0.5`), save them (`stackdoctor target add`), or describe a whole infrastructure in a workspace file.

## Saved targets

`stackdoctor target add NAME --ssh DESTINATION` stores a target in `$XDG_CONFIG_HOME/stackdoctor/config.yaml` (default `~/.config/stackdoctor/config.yaml`, mode 0600). It holds names and destinations, never secrets. `stackdoctor target list` shows them, and the environments of the workspace file if there is one.

## Workspace file: `stackdoctor.yaml`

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
        providers: [linux]       # optional: only these providers (docker, linux)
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
stackdoctor diagnose --env production
stackdoctor scan -e development -o json
stackdoctor graph --env production -o mermaid
stackdoctor tui --env production
stackdoctor diagnose -t prod-db          # one target of the workspace
```

### Where the file is read from

`--config PATH`, or the first `stackdoctor.yaml` found in the working directory or a parent directory (like `.git`). The file is **only read when you ask for it**: with `--env`, or with `-t NAME` naming one of its targets. A plain `stackdoctor scan` always scans this machine, so a workspace file in a parent directory can never make StackDoctor connect somewhere on its own.

### What cannot be configured

- Read-only mode and secret redaction are always on; there is no setting to turn them off.
- No passwords, keys or tokens: SSH uses your agent and keys, host keys are checked against `known_hosts`.

### Errors

The file is validated before anything connects. Errors name the file and line, e.g. `stackdoctor.yaml:12: environment production, target 2: set exactly one of ssh, context or local: true`. Unknown fields are errors, so typos do not silently change what is scanned.

## Snapshots

`stackdoctor snapshot create` stores snapshots on this machine only, never on a target:

- `$XDG_DATA_HOME/stackdoctor/snapshots/` if set, else `~/Library/Application Support/stackdoctor/snapshots/` on macOS and `~/.local/share/stackdoctor/snapshots/` elsewhere;
- one directory per workspace (`default` outside a workspace), one gzip-compressed JSON file per snapshot, mode 0600.

They are redacted before they are written and hold no logs. `snapshot list`, `snapshot show NAME`, `snapshot delete NAME` manage them; a name used in two workspaces is written `WORKSPACE/NAME`.

## Partial failure

Targets of an environment are scanned in parallel, at most `settings.concurrency` at a time, each with its own `settings.timeout`. One unreachable target never stops the others: it is listed with what failed, and the text output ends with a line like `3 targets: 2 scanned, 1 failed (prod-db).` Exit code 3 is used only when no target could be reached at all; otherwise `diagnose` exits on findings as usual (`--fail-on`).
