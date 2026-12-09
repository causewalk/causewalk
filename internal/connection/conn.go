package connection

import (
	"context"
	"net"
	"time"
)

// Dialer opens network connections from the target's point of view.
// For a local target that is this machine; for SSH targets (M1.3) it will be
// a channel over the SSH connection.
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// Info describes a connection for humans, e.g. "local".
type Info struct {
	Type        string `json:"type"`
	Description string `json:"description"`
}

// Conn is an open connection to a target.
type Conn interface {
	Dialer
	Describe() Info
	Close() error
}

// Local is a connection to the machine StackDoctor runs on.
type Local struct {
	dialer net.Dialer
}

// NewLocal returns a connection to the local machine.
func NewLocal() *Local {
	return &Local{dialer: net.Dialer{Timeout: 5 * time.Second}}
}

// DialContext implements Dialer.
func (l *Local) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return l.dialer.DialContext(ctx, network, addr)
}

// Describe implements Conn.
func (l *Local) Describe() Info { return Info{Type: "local", Description: "this machine"} }

// Close implements Conn.
func (l *Local) Close() error { return nil }
