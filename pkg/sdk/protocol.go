package sdk

import (
	"encoding/json"
	"time"
)

// ProtocolVersion is the plugin protocol version this package speaks.
const ProtocolVersion = 1

// MaxMessage is the largest message either side accepts, in bytes.
const MaxMessage = 4 << 20

// Methods the host calls on the plugin.
const (
	MethodInitialize = "initialize"
	MethodEnrich     = "enrich"
	MethodShutdown   = "shutdown"
)

// Methods the plugin calls on the host, only while an enrich call is running.
const (
	MethodRun   = "host.run"
	MethodDial  = "host.dial"
	MethodSend  = "host.send"
	MethodRecv  = "host.recv"
	MethodClose = "host.close"
)

// Limits of the brokered streams.
const (
	MaxStreams   = 8
	MaxRecv      = 64 << 10
	MaxRecvWait  = 30 * time.Second
	DefaultRecvW = 10 * time.Second
)

// Message is one JSON-RPC 2.0 message: a request (Method set, ID set), a
// notification (Method set, no ID) or a response (Result or Error set).
type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int64          `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// Error is a JSON-RPC error. Refusals by the host use CodeRefused.
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Message }

// JSON-RPC error codes.
const (
	CodeParse          = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternal       = -32603
	// CodeRefused means the host refused a call: not declared in
	// plugin.yaml, not allowlisted, unknown service, or outside enrich.
	CodeRefused = -32001
)

// InitializeParams starts the session.
type InitializeParams struct {
	ProtocolVersion  int    `json:"protocol_version"`
	CausewalkVersion string `json:"causewalk_version"`
}

// InitializeResult identifies the plugin; Name must match plugin.yaml.
type InitializeResult struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	ProtocolVersion int    `json:"protocol_version"`
}

// TargetInfo names the scanned target. Connection is local, ssh or
// docker-context; the plugin never gets the connection itself.
type TargetInfo struct {
	Name       string `json:"name"`
	Connection string `json:"connection"`
}

// Service is a service another provider discovered on the target.
type Service struct {
	// ID is "<target>/<kind>/<name>"; use it to address observations, gaps
	// and host.dial.
	ID             string            `json:"id"`
	Target         string            `json:"target"`
	Name           string            `json:"name"`
	Kind           string            `json:"kind"`
	Type           string            `json:"type"`
	Project        string            `json:"project,omitempty"`
	ComposeService string            `json:"compose_service,omitempty"`
	Image          string            `json:"image,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
}

// Observation is a fact about a service (or the host, when Service is
// empty). Input observations carry their Provider; a plugin's own
// observations get the plugin as provider and need a Kind
// "<plugin>.<kind>" or "plugin.finding".
type Observation struct {
	Service  string          `json:"service,omitempty"`
	Provider string          `json:"provider,omitempty"`
	Kind     string          `json:"kind"`
	At       time.Time       `json:"at,omitzero"`
	Data     json.RawMessage `json:"data"`
}

// Decode unmarshals the observation's data.
func (o Observation) Decode(v any) error { return json.Unmarshal(o.Data, v) }

// NewObservation encodes data into an observation.
func NewObservation(service, kind string, at time.Time, data any) (Observation, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return Observation{}, err
	}
	return Observation{Service: service, Kind: kind, At: at, Data: raw}, nil
}

// Gap is something the plugin could not check, with an actionable reason.
type Gap struct {
	Service string `json:"service,omitempty"`
	Check   string `json:"check"`
	Reason  string `json:"reason"`
}

// EnrichParams is what the plugin gets for one target.
type EnrichParams struct {
	Target   TargetInfo `json:"target"`
	Services []Service  `json:"services"`
	// Observations are those of the kinds listed in plugin.yaml, redacted.
	Observations []Observation `json:"observations"`
	// WindowSeconds is how far back the run looks (--since).
	WindowSeconds int `json:"window_seconds"`
	// LogTail is the maximum of log lines per service the user asked for.
	LogTail int `json:"log_tail"`
	// Now is the collection time; use it for observation times.
	Now time.Time `json:"now"`
}

// EnrichResult is what the plugin found.
type EnrichResult struct {
	Observations []Observation `json:"observations,omitempty"`
	Gaps         []Gap         `json:"gaps,omitempty"`
}

// RunParams asks the host to run an allowlisted command declared in
// plugin.yaml, e.g. {"command": "linux.meminfo"}.
type RunParams struct {
	Command string   `json:"command"`
	Args    []string `json:"args,omitempty"`
}

// RunResult is the command's output; a non-zero exit is not an error.
type RunResult struct {
	Stdout    []byte `json:"stdout"`
	Stderr    []byte `json:"stderr"`
	ExitCode  int    `json:"exit_code"`
	Truncated bool   `json:"truncated,omitempty"`
}

// DialParams asks for a TCP connection to a port declared in plugin.yaml on
// a service of the target; the host picks the address.
type DialParams struct {
	Service string `json:"service"`
	Port    int    `json:"port"`
}

// DialResult names the opened stream.
type DialResult struct {
	Stream int `json:"stream"`
}

// SendParams writes data to a stream.
type SendParams struct {
	Stream int    `json:"stream"`
	Data   []byte `json:"data"`
}

// RecvParams reads up to Max bytes (≤ MaxRecv), waiting at most TimeoutMS
// (≤ MaxRecvWait) for the first byte.
type RecvParams struct {
	Stream    int `json:"stream"`
	Max       int `json:"max"`
	TimeoutMS int `json:"timeout_ms"`
}

// RecvResult holds what was read; EOF means the peer closed the connection.
// An expired timeout returns no data, EOF false and no error.
type RecvResult struct {
	Data []byte `json:"data"`
	EOF  bool   `json:"eof,omitempty"`
}

// CloseParams closes a stream.
type CloseParams struct {
	Stream int `json:"stream"`
}
