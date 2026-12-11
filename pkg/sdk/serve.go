package sdk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

// Info identifies a plugin. Name must equal the name in plugin.yaml.
type Info struct {
	Name    string
	Version string
}

// Plugin is what a plugin implements.
type Plugin interface {
	// Enrich examines one target. Use h for brokered access; it is valid
	// only during this call.
	Enrich(ctx context.Context, h Host, p EnrichParams) (EnrichResult, error)
}

// EnrichFunc adapts a function to Plugin.
type EnrichFunc func(ctx context.Context, h Host, p EnrichParams) (EnrichResult, error)

// Enrich implements Plugin.
func (f EnrichFunc) Enrich(ctx context.Context, h Host, p EnrichParams) (EnrichResult, error) {
	return f(ctx, h, p)
}

// Serve runs the plugin on stdin/stdout until the host closes stdin (after
// shutdown).
func Serve(info Info, p Plugin) error {
	return ServeIO(context.Background(), os.Stdin, os.Stdout, info, p)
}

// ServeIO is Serve on any reader and writer, e.g. for tests.
func ServeIO(ctx context.Context, r io.Reader, w io.Writer, info Info, p Plugin) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var peer *Peer
	handler := func(ctx context.Context, method string, params json.RawMessage) (any, error) {
		switch method {
		case MethodInitialize:
			var in InitializeParams
			if err := json.Unmarshal(params, &in); err != nil {
				return nil, &Error{Code: CodeInvalidParams, Message: err.Error()}
			}
			if in.ProtocolVersion != ProtocolVersion {
				return nil, &Error{Code: CodeInvalidRequest,
					Message: fmt.Sprintf("protocol version %d not supported (plugin speaks %d)", in.ProtocolVersion, ProtocolVersion)}
			}
			return InitializeResult{Name: info.Name, Version: info.Version, ProtocolVersion: ProtocolVersion}, nil
		case MethodEnrich:
			var in EnrichParams
			if err := json.Unmarshal(params, &in); err != nil {
				return nil, &Error{Code: CodeInvalidParams, Message: err.Error()}
			}
			h := &rpcHost{peer: peer, ctx: ctx}
			defer h.closeStreams()
			res, err := p.Enrich(ctx, h, in)
			if err != nil {
				return nil, err
			}
			return res, nil
		case MethodShutdown:
			// The host closes stdin after this reply, which ends Run.
			return struct{}{}, nil
		default:
			return nil, &Error{Code: CodeMethodNotFound, Message: "unknown method " + method}
		}
	}
	peer = NewPeer(r, w, handler)
	if err := peer.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}
