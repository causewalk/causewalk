package sdk

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// Host is the plugin's brokered access to the target. Every call is checked
// against plugin.yaml; a refusal is an *Error with CodeRefused.
type Host interface {
	// Run runs an allowlisted command declared under commands:.
	Run(ctx context.Context, command string, args ...string) (RunResult, error)
	// Dial opens a TCP connection to a port declared under dial_ports: on
	// a service of the target. The connection is valid until Enrich returns.
	Dial(ctx context.Context, service string, port int) (net.Conn, error)
}

type rpcHost struct {
	peer *Peer
	// ctx is the enrich call's: streams live as long as it, like a
	// net.Conn outlives the context it was dialled with.
	ctx context.Context

	mu      sync.Mutex
	streams []*streamConn
}

func (h *rpcHost) Run(ctx context.Context, command string, args ...string) (RunResult, error) {
	var res RunResult
	err := h.peer.Call(ctx, MethodRun, RunParams{Command: command, Args: args}, &res)
	return res, err
}

func (h *rpcHost) Dial(ctx context.Context, service string, port int) (net.Conn, error) {
	var res DialResult
	if err := h.peer.Call(ctx, MethodDial, DialParams{Service: service, Port: port}, &res); err != nil {
		return nil, err
	}
	c := &streamConn{peer: h.peer, id: res.Stream, ctx: h.ctx}
	h.mu.Lock()
	h.streams = append(h.streams, c)
	h.mu.Unlock()
	return c, nil
}

func (h *rpcHost) closeStreams() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.streams {
		_ = c.Close()
	}
}

// streamConn is a net.Conn over host.send / host.recv. Deadlines bound the
// wait of each call; there is no local buffering beyond one recv.
type streamConn struct {
	peer *Peer
	id   int
	ctx  context.Context

	mu            sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
	buf           []byte
	eof, closed   bool
}

type addr struct{ s string }

func (a addr) Network() string { return "causewalk" }
func (a addr) String() string  { return a.s }

func (c *streamConn) callCtx(deadline time.Time) (context.Context, context.CancelFunc) {
	if deadline.IsZero() {
		return context.WithCancel(c.ctx)
	}
	return context.WithDeadline(c.ctx, deadline)
}

func (c *streamConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if len(c.buf) > 0 {
		n := copy(b, c.buf)
		c.buf = c.buf[n:]
		c.mu.Unlock()
		return n, nil
	}
	if c.eof {
		c.mu.Unlock()
		return 0, io.EOF
	}
	deadline := c.readDeadline
	c.mu.Unlock()

	for {
		wait := DefaultRecvW
		if !deadline.IsZero() {
			wait = time.Until(deadline)
			if wait <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
		}
		wait = min(wait, MaxRecvWait)
		ctx, cancel := c.callCtx(deadline)
		var res RecvResult
		err := c.peer.Call(ctx, MethodRecv, RecvParams{Stream: c.id, Max: min(max(len(b), 1), MaxRecv),
			TimeoutMS: max(int(wait/time.Millisecond), 1)}, &res)
		cancel()
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return 0, os.ErrDeadlineExceeded
			}
			return 0, err
		}
		c.mu.Lock()
		n := copy(b, res.Data)
		c.buf = append(c.buf, res.Data[n:]...)
		if res.EOF {
			c.eof = true
		}
		c.mu.Unlock()
		switch {
		case n > 0:
			return n, nil
		case res.EOF:
			return 0, io.EOF
		}
		// Timed out on the host without data: wait again until our own
		// deadline (or forever, like a net.Conn without deadline).
	}
}

func (c *streamConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	deadline := c.writeDeadline
	c.mu.Unlock()
	written := 0
	for len(b) > 0 {
		chunk := b[:min(len(b), MaxRecv)]
		ctx, cancel := c.callCtx(deadline)
		err := c.peer.Call(ctx, MethodSend, SendParams{Stream: c.id, Data: chunk}, nil)
		cancel()
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return written, os.ErrDeadlineExceeded
			}
			return written, err
		}
		written += len(chunk)
		b = b[len(chunk):]
	}
	return written, nil
}

func (c *streamConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.ctx), 5*time.Second)
	defer cancel()
	return c.peer.Call(ctx, MethodClose, CloseParams{Stream: c.id}, nil)
}

func (c *streamConn) LocalAddr() net.Addr  { return addr{"plugin"} }
func (c *streamConn) RemoteAddr() net.Addr { return addr{"stream"} }

func (c *streamConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline, c.writeDeadline = t, t
	c.mu.Unlock()
	return nil
}

func (c *streamConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *streamConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}
