package sdk_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/causewalk/causewalk/pkg/sdk"
)

// fakeHost plays Causewalk: it calls the plugin and answers host.* calls with
// an in-memory echo stream.
type fakeHost struct {
	peer *sdk.Peer

	mu      sync.Mutex
	streams map[int]net.Conn
	calls   []string
}

func startPlugin(t *testing.T, p sdk.Plugin) *fakeHost {
	t.Helper()
	hostR, pluginW := io.Pipe()
	pluginR, hostW := io.Pipe()
	h := &fakeHost{streams: map[int]net.Conn{}}
	h.peer = sdk.NewPeer(hostR, hostW, h.handle)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sdk.ServeIO(ctx, pluginR, pluginW, sdk.Info{Name: "echo", Version: "1.0"}, p) }()
	go func() { _ = h.peer.Run(ctx) }()
	t.Cleanup(func() {
		_ = hostW.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("ServeIO: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("plugin did not stop after stdin closed")
		}
		cancel()
	})
	return h
}

func (h *fakeHost) handle(_ context.Context, method string, raw json.RawMessage) (any, error) {
	h.mu.Lock()
	h.calls = append(h.calls, method)
	h.mu.Unlock()
	switch method {
	case sdk.MethodRun:
		var in sdk.RunParams
		_ = json.Unmarshal(raw, &in)
		if in.Command != "linux.uptime" {
			return nil, &sdk.Error{Code: sdk.CodeRefused, Message: "command " + in.Command + " is not declared"}
		}
		return sdk.RunResult{Stdout: []byte("12.5 3.0\n")}, nil
	case sdk.MethodDial:
		a, b := net.Pipe()
		go func() { // echo server that upper-cases one line, then closes
			r := bufio.NewReader(b)
			line, _ := r.ReadString('\n')
			_, _ = b.Write([]byte(strings.ToUpper(line)))
			_ = b.Close()
		}()
		h.mu.Lock()
		id := len(h.streams) + 1
		h.streams[id] = a
		h.mu.Unlock()
		return sdk.DialResult{Stream: id}, nil
	case sdk.MethodSend:
		var in sdk.SendParams
		_ = json.Unmarshal(raw, &in)
		_, err := h.stream(in.Stream).Write(in.Data)
		return struct{}{}, err
	case sdk.MethodRecv:
		var in sdk.RecvParams
		_ = json.Unmarshal(raw, &in)
		c := h.stream(in.Stream)
		_ = c.SetReadDeadline(time.Now().Add(time.Duration(in.TimeoutMS) * time.Millisecond))
		buf := make([]byte, in.Max)
		n, err := c.Read(buf)
		res := sdk.RecvResult{Data: buf[:n]}
		if errors.Is(err, io.EOF) {
			res.EOF = true
		}
		return res, nil
	case sdk.MethodClose:
		return struct{}{}, nil
	}
	return nil, &sdk.Error{Code: sdk.CodeMethodNotFound, Message: method}
}

func (h *fakeHost) stream(id int) net.Conn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.streams[id]
}

func TestServeRoundTrip(t *testing.T) {
	t.Parallel()
	plugin := sdk.EnrichFunc(func(ctx context.Context, h sdk.Host, p sdk.EnrichParams) (sdk.EnrichResult, error) {
		var res sdk.EnrichResult
		run, err := h.Run(ctx, "linux.uptime")
		if err != nil {
			return res, err
		}
		_, err = h.Run(ctx, "linux.meminfo")
		var e *sdk.Error
		if !errors.As(err, &e) || e.Code != sdk.CodeRefused {
			return res, fmt.Errorf("undeclared command was not refused: %w", err)
		}
		c, err := h.Dial(ctx, p.Services[0].ID, 11211)
		if err != nil {
			return res, err
		}
		if _, err := c.Write([]byte("ping\n")); err != nil {
			return res, err
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		reply, err := io.ReadAll(c)
		if err != nil {
			return res, err
		}
		o, err := sdk.NewObservation(p.Services[0].ID, "echo.result", p.Now, map[string]string{"uptime": string(run.Stdout), "reply": string(reply)})
		if err != nil {
			return res, err
		}
		f, err := sdk.FindingObservation(p.Services[0].ID, p.Now, sdk.Finding{RuleID: "echo.found", Title: "Found", Severity: sdk.SeverityInfo,
			Confidence: sdk.ConfidenceLow, Role: sdk.RoleEither, Evidence: []sdk.Evidence{{Source: "metrics", Text: "x"}}})
		if err != nil {
			return res, err
		}
		res.Observations = append(res.Observations, o, f)
		res.Gaps = append(res.Gaps, sdk.Gap{Check: "echo.extra", Reason: "not implemented"})
		return res, nil
	})
	h := startPlugin(t, plugin)
	ctx := context.Background()

	var init sdk.InitializeResult
	if err := h.peer.Call(ctx, sdk.MethodInitialize, sdk.InitializeParams{ProtocolVersion: sdk.ProtocolVersion}, &init); err != nil {
		t.Fatal(err)
	}
	if init.Name != "echo" || init.ProtocolVersion != 1 {
		t.Fatalf("initialize: %+v", init)
	}
	now := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	var res sdk.EnrichResult
	err := h.peer.Call(ctx, sdk.MethodEnrich, sdk.EnrichParams{
		Target: sdk.TargetInfo{Name: "local", Connection: "local"}, Now: now,
		Services: []sdk.Service{{ID: "local/container/cache", Name: "cache", Kind: "container"}},
	}, &res)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Observations) != 2 || len(res.Gaps) != 1 {
		t.Fatalf("result: %+v", res)
	}
	var got map[string]string
	if err := res.Observations[0].Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got["reply"] != "PING\n" || got["uptime"] != "12.5 3.0\n" {
		t.Errorf("observation data %v", got)
	}
	if !res.Observations[0].At.Equal(now) || res.Observations[1].Kind != sdk.KindFinding {
		t.Errorf("observations %+v", res.Observations)
	}
	if err := h.peer.Call(ctx, sdk.MethodShutdown, struct{}{}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestServeRejectsOtherProtocolVersion(t *testing.T) {
	t.Parallel()
	h := startPlugin(t, sdk.EnrichFunc(func(context.Context, sdk.Host, sdk.EnrichParams) (sdk.EnrichResult, error) {
		return sdk.EnrichResult{}, nil
	}))
	err := h.peer.Call(context.Background(), sdk.MethodInitialize, sdk.InitializeParams{ProtocolVersion: 2}, nil)
	var e *sdk.Error
	if !errors.As(err, &e) || !strings.Contains(e.Message, "protocol version 2") {
		t.Fatalf("err %v", err)
	}
	err = h.peer.Call(context.Background(), "nope", nil, nil)
	if !errors.As(err, &e) || e.Code != sdk.CodeMethodNotFound {
		t.Fatalf("unknown method: %v", err)
	}
}

func TestPeerRejectsOversizedMessage(t *testing.T) {
	t.Parallel()
	r := strings.NewReader(strings.Repeat("x", sdk.MaxMessage+2) + "\n")
	p := sdk.NewPeer(r, io.Discard, nil)
	if err := p.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("err %v", err)
	}
}
