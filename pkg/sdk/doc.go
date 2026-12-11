// Package sdk is the public API for Causewalk plugins (protocol version 1).
//
// A plugin is a separate program that Causewalk starts for each scanned
// target. It receives the target's services and the observations it declared
// in its plugin.yaml, may ask the host to run allowlisted commands or open
// TCP connections to declared ports, and returns observations, findings (as
// data, see FindingObservation) and capability gaps.
//
// A minimal plugin:
//
//	func main() {
//		err := sdk.Serve(sdk.Info{Name: "memcached", Version: "0.1.0"}, sdk.EnrichFunc(enrich))
//		if err != nil {
//			os.Exit(1)
//		}
//	}
//
//	func enrich(ctx context.Context, h sdk.Host, p sdk.EnrichParams) (sdk.EnrichResult, error) {
//		...
//	}
//
// The wire protocol is JSON-RPC 2.0 with one JSON object per line on
// stdin/stdout; the types in this package are its messages. Plugins in other
// languages can implement it directly. Protocol version 1 is stable: fields
// may be added, never renamed or removed. This package imports nothing from
// Causewalk's internal packages.
//
// Plugins must not write to stdout themselves: it carries the protocol.
// Write diagnostics to stderr, which Causewalk shows only with --debug.
package sdk
