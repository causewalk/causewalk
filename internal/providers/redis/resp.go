package redis

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// A deliberately tiny RESP2 client. Causewalk sends three commands, all
// read-only: AUTH, INFO and ACL LOG <count>. A general client library would
// also send HELLO, CLIENT SETINFO and retries on its own; this one sends
// exactly what is written in collect, which keeps the read-only promise
// auditable (same reasoning as the GET-only Docker client, ADR-008).

// Limits on what a reply may contain.
const (
	maxBulk  = 1 << 20 // INFO is a few KB
	maxArray = 1024
	maxDepth = 4
	maxLine  = 64 << 10
)

// replyError is an error reply from the server, e.g. "NOAUTH Authentication required.".
type replyError struct{ msg string }

func (e *replyError) Error() string { return e.msg }

// prefix returns the error code, e.g. NOAUTH, WRONGPASS, ERR.
func (e *replyError) prefix() string {
	code, _, _ := strings.Cut(e.msg, " ")
	return code
}

type client struct {
	conn    net.Conn
	r       *bufio.Reader
	timeout time.Duration
}

func newClient(c net.Conn, timeout time.Duration) *client {
	return &client{conn: c, r: bufio.NewReader(c), timeout: timeout}
}

// do sends one command and reads its reply. A server error reply is
// returned as *replyError.
func (c *client) do(args ...string) (any, error) {
	if err := c.conn.SetDeadline(time.Now().Add(c.timeout)); err != nil {
		return nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := io.WriteString(c.conn, b.String()); err != nil {
		return nil, fmt.Errorf("send %s: %w", args[0], err)
	}
	v, err := c.read(0)
	if err != nil {
		var re *replyError
		if errors.As(err, &re) {
			return nil, err
		}
		return nil, fmt.Errorf("read reply to %s: %w", args[0], err)
	}
	return v, nil
}

func (c *client) line() (string, error) {
	s, err := c.r.ReadString('\n')
	if err != nil {
		return "", err
	}
	if len(s) > maxLine {
		return "", errors.New("reply line too long")
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.TrimSuffix(s, "\r"), nil
}

// read parses one reply: simple string, error, integer, bulk string (nil
// when null), array ([]any, nil when null).
func (c *client) read(depth int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("reply nested too deep")
	}
	l, err := c.line()
	if err != nil {
		return nil, err
	}
	if l == "" {
		return nil, errors.New("empty reply")
	}
	body := l[1:]
	switch l[0] {
	case '+':
		return body, nil
	case '-':
		return nil, &replyError{msg: body}
	case ':':
		n, err := strconv.ParseInt(body, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("bad integer reply %q", body)
		}
		return n, nil
	case '$':
		n, err := strconv.Atoi(body)
		if err != nil || n < -1 || n > maxBulk {
			return nil, fmt.Errorf("bad bulk length %q", body)
		}
		if n == -1 {
			return nil, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(c.r, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*':
		n, err := strconv.Atoi(body)
		if err != nil || n < -1 || n > maxArray {
			return nil, fmt.Errorf("bad array length %q", body)
		}
		if n == -1 {
			return nil, nil
		}
		out := make([]any, n)
		for i := range out {
			// An error inside an array is a value, not a failed command.
			v, err := c.read(depth + 1)
			var re *replyError
			if errors.As(err, &re) {
				v, err = re, nil
			}
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown reply type %q", l[0])
}
