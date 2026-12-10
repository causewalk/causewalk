package connection

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// noDeadline behaves like an SSH channel: deadlines are not supported.
type noDeadline struct{ net.Conn }

func (noDeadline) SetDeadline(time.Time) error {
	return errors.New("ssh: tcpChan: deadline not supported")
}
func (noDeadline) SetReadDeadline(time.Time) error {
	return errors.New("ssh: tcpChan: deadline not supported")
}
func (noDeadline) SetWriteDeadline(time.Time) error {
	return errors.New("ssh: tcpChan: deadline not supported")
}

func TestDeadlineEmulation(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer b.Close()
	c := withDeadlines(noDeadline{a})
	if _, ok := c.(*deadlineConn); !ok {
		t.Fatalf("not wrapped: %T", c)
	}
	// Data flows normally with a deadline in the future.
	if err := c.SetDeadline(time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = b.Write([]byte("ok")) }()
	buf := make([]byte, 2)
	if _, err := c.Read(buf); err != nil || string(buf) != "ok" {
		t.Fatalf("read %q %v", buf, err)
	}
	// Clearing it and setting a short one ends a blocked read.
	if err := c.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := c.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("blocked read: %v, want deadline exceeded", err)
	}
	if err := c.SetDeadline(time.Now().Add(time.Hour)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("after expiry: %v", err)
	}
}

func TestDeadlineSupportedIsNotWrapped(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, ok := withDeadlines(a).(*deadlineConn); ok {
		t.Error("net.Pipe supports deadlines and must not be wrapped")
	}
}
