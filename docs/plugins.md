# Plugins

Plugins add checks for technologies Causewalk does not know (Kafka, RabbitMQ, memcached…) without a fork. A plugin is a separate program; Causewalk starts it for each scanned target, hands it what the target's scan found, and brokers the little target access it declared. Plugins speak protocol version 1 (ARCHITECTURE §15); Go plugins use [`pkg/sdk`](../pkg/sdk).

## Using a plugin

A plugin is a directory in the plugins folder next to your user config, `~/.config/causewalk/plugins/NAME/` (or `$XDG_CONFIG_HOME/causewalk/plugins/NAME/`). It holds `plugin.yaml` and the executable that file names.

```bash
# Build and install the example memcached plugin
mkdir -p ~/.config/causewalk/plugins/memcached
go build -o ~/.config/causewalk/plugins/memcached/causewalk-plugin-memcached ./examples/plugins/memcached
cp examples/plugins/memcached/plugin.yaml ~/.config/causewalk/plugins/memcached/

causewalk plugin list                # memcached  0.1.0  untrusted  not trusted; review it and run …
causewalk plugin trust memcached     # shows what it may do, asks, records the SHA-256 of both files
causewalk diagnose -t prod           # the plugin runs for every scanned target
causewalk plugin untrust memcached   # stop it; the files stay
```

### Trust

**Nothing runs until you trust it.** `plugin trust` shows the plugin's declared capabilities and the SHA-256 of `plugin.yaml` and of the executable, asks for confirmation (`--yes` where there is no terminal), and stores the digests in the user config. It never runs the plugin.

On every scan the files are hashed again right before the plugin starts. A plugin is not run, and every scanned target shows a "Not checked" line saying why, when:

- it was never trusted;
- `plugin.yaml` or the executable changed since you trusted it (a new version, or a new capability): review it and trust it again;
- the plugin directory or a plugin file is writable by group or others (`chmod go-w`), or is a symbolic link;
- the manifest is invalid.

The same holds for the MCP server: an agent can never make an untrusted or changed plugin run.

**A plugin runs on your machine with your privileges.** Causewalk cannot sandbox it. Trusting a plugin is like installing a program: trust only plugins whose source you trust. What Causewalk does guarantee is that the plugin's access to *targets* goes only through the host, limited to what `plugin.yaml` declares, and read-only.

### Limiting plugins to some targets

A plugin is a provider named after itself. A target's `providers:` list in `causewalk.yaml` restricts which providers run on it, plugins included:

```yaml
environments:
  production:
    targets:
      - name: cache-host
        ssh: deploy@cache1
        providers: [docker, memcached]
```

## What a plugin may do

| | |
|---|---|
| **Gets** | The target's name and connection type, its services (name, kind, type, image, Compose project, labels with secrets masked), the observations of the kinds listed under `observations:` (redacted like every output), the `--since` window and the time of the scan. |
| **May ask the host** | To run allowlisted Causewalk commands listed under `commands:` (the same read-only argv commands the built-in providers use, e.g. `linux.meminfo`), and to open TCP connections to ports listed under `dial_ports:` on services of the target. The host picks the address (a container's IP or published port, or a declared service's address), over the SSH connection for remote targets. At most 8 connections at a time. |
| **Never gets** | A shell, arbitrary commands, the SSH connection, the Docker socket, credentials or keyring entries, other targets' data. |
| **Returns** | Observations of kind `NAME.<kind>`, findings (see below) and "Not checked" gaps. Everything is redacted before output. |

## plugin.yaml

```yaml
name: memcached                  # = the directory name; lower-case, not a built-in provider name
version: 0.1.0
description: Connection limit and eviction checks for memcached containers.
executable: causewalk-plugin-memcached   # a file in this directory
commands: []                     # allowlisted CommandIDs (internal/connection/commands.go)
dial_ports: [11211]              # TCP ports of discovered services
observations: [container.state]  # built-in observation kinds it receives
```

Unknown fields are errors. Changing the file changes its digest, so a plugin cannot gain a capability without a new `plugin trust`.

## Writing a plugin in Go

```go
package main

import (
	"context"
	"os"

	"github.com/causewalk/causewalk/pkg/sdk"
)

func main() {
	if err := sdk.Serve(sdk.Info{Name: "memcached", Version: "0.1.0"}, sdk.EnrichFunc(enrich)); err != nil {
		os.Exit(1)
	}
}

func enrich(ctx context.Context, h sdk.Host, p sdk.EnrichParams) (sdk.EnrichResult, error) {
	var res sdk.EnrichResult
	for _, s := range p.Services {
		// pick your services, then e.g.
		c, err := h.Dial(ctx, s.ID, 11211) // a net.Conn through the host
		...
	}
	return res, nil
}
```

[`examples/plugins/memcached`](../examples/plugins/memcached) is a complete plugin with tests.

Rules for plugin authors:

- **Read-only.** Send only commands that read (memcached `stats`, Kafka metadata requests, `INFO`…). Causewalk's promise to its users is that nothing on a target changes.
- **Never write to stdout**: it carries the protocol. Write diagnostics to stderr; Causewalk shows them (redacted) with `--debug`.
- **Report what you could not check** as a gap with an actionable reason, instead of failing: `sdk.Gap{Service: id, Check: "memcached.stats", Reason: "connection refused on port 11211"}`.
- **Findings are candidates.** Report them as data with `sdk.FindingObservation`:

  ```go
  f := sdk.Finding{
  	RuleID: "memcached.connection-limit", // NAME.<kebab-name>
  	Title: "memcached refuses connections at its connection limit",
  	Severity: sdk.SeverityError, Confidence: sdk.ConfidenceHigh, Role: sdk.RoleCause,
  	Evidence: []sdk.Evidence{{Source: "metrics", Text: "listen_disabled_num 3 …"}},
  	Recommendation: []sdk.Step{{Text: "Check which clients hold the connections …"}},
  }
  o, err := sdk.FindingObservation(s.ID, p.Now, f)
  ```

  The built-in `plugin.findings` detector checks each one: the rule ID must be in the plugin's namespace, the service must exist, severity, confidence and role must be valid, and there must be evidence. Invalid ones are dropped. Valid ones are correlated with every other finding, so a memcached at its connection limit can be shown as the root cause of an application's errors. Recommendations follow the same rules as built-in ones: ordered, run manually, a backup or verification before anything that changes data.

## Other languages

The protocol is JSON-RPC 2.0 with one JSON object per line on stdin/stdout, messages up to 4 MiB:

1. The host sends `initialize` `{protocol_version: 1, causewalk_version}`; answer `{name, version, protocol_version: 1}`.
2. The host sends `enrich` with the target, services and observations. While handling it, you may send `host.run`, `host.dial`, `host.send`, `host.recv` and `host.close` requests (bytes are base64, as Go's `encoding/json` encodes `[]byte`). Answer with `{observations, gaps}`.
3. The host sends `shutdown`, then closes stdin; exit.

The message types and their JSON field names are in [`pkg/sdk/protocol.go`](../pkg/sdk/protocol.go) and [`pkg/sdk/finding.go`](../pkg/sdk/finding.go). A refused host call is a JSON-RPC error with code `-32001`.
