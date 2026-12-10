package connection

import (
	"net"
	"os"
	"sync"
	"time"
)

// deadlineConn adds deadlines to a connection that does not support them.
// SSH channels (direct-tcpip) return "deadline not supported", so database
// clients that bound each request with SetDeadline (pgx, the Redis client)
// could hang on a stalled server. When a deadline passes, the connection is
// closed and pending and later reads and writes fail with
// os.ErrDeadlineExceeded. Unlike a real deadline this is final, which is
// fine for the short, single-use sessions Causewalk opens.
type deadlineConn struct {
	net.Conn

	mu      sync.Mutex
	timer   *time.Timer
	expired bool
}

// withDeadlines wraps c when it cannot set deadlines itself.
func withDeadlines(c net.Conn) net.Conn {
	if c.SetDeadline(time.Time{}) == nil {
		return c
	}
	return &deadlineConn{Conn: c}
}

func (c *deadlineConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.expired {
		return os.ErrDeadlineExceeded
	}
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if t.IsZero() {
		return nil
	}
	c.timer = time.AfterFunc(time.Until(t), func() {
		c.mu.Lock()
		c.expired = true
		c.mu.Unlock()
		_ = c.Conn.Close()
	})
	return nil
}

// Read and write deadlines share the one timer: the clients Causewalk uses
// set both to the same time.
func (c *deadlineConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *deadlineConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }

func (c *deadlineConn) err(err error) error {
	if err == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.expired {
		return os.ErrDeadlineExceeded
	}
	return err
}

func (c *deadlineConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	return n, c.err(err)
}

func (c *deadlineConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	return n, c.err(err)
}

func (c *deadlineConn) Close() error {
	c.mu.Lock()
	if c.timer != nil {
		c.timer.Stop()
	}
	c.mu.Unlock()
	return c.Conn.Close()
}
