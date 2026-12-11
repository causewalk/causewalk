package sdk

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// Handler answers a request from the other side. Returning an *Error sends
// that error; any other error is sent as CodeInternal.
type Handler func(ctx context.Context, method string, params json.RawMessage) (any, error)

// ErrClosed is returned by Call after the peer's input ended.
var ErrClosed = errors.New("plugin connection closed")

// Peer is one end of a JSON-RPC 2.0 connection with one message per line.
// Both ends may call each other; requests are handled concurrently. Plugins
// normally use Serve instead; the host uses Peer directly.
type Peer struct {
	r       io.Reader
	handler Handler

	wmu sync.Mutex
	w   io.Writer

	mu      sync.Mutex
	nextID  int64
	pending map[int64]chan Message
	closed  bool
}

// NewPeer returns a peer reading r and writing w. handler may be nil when
// the other side never calls.
func NewPeer(r io.Reader, w io.Writer, handler Handler) *Peer {
	return &Peer{r: r, w: w, handler: handler, pending: map[int64]chan Message{}}
}

// Run reads messages until r ends, ctx is cancelled or a message is
// malformed. Pending calls fail with ErrClosed when it returns. Handlers get
// a context cancelled when Run returns.
func (p *Peer) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	// Handlers blocked in Call return once ctx is cancelled and pending
	// calls are closed; only then wait for them.
	defer func() {
		cancel()
		p.closeAll()
		wg.Wait()
	}()

	lines := make(chan []byte)
	errc := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(p.r)
		sc.Buffer(make([]byte, 64<<10), MaxMessage+1)
		for sc.Scan() {
			line := append([]byte(nil), sc.Bytes()...)
			select {
			case lines <- line:
			case <-ctx.Done():
				return
			}
		}
		err := sc.Err()
		if errors.Is(err, bufio.ErrTooLong) {
			err = fmt.Errorf("message larger than %d bytes", MaxMessage)
		}
		errc <- err
	}()

	for {
		var line []byte
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errc:
			return err
		case line = <-lines:
		}
		if len(line) == 0 {
			continue
		}
		var m Message
		if err := json.Unmarshal(line, &m); err != nil {
			return fmt.Errorf("malformed message: %w", err)
		}
		switch {
		case m.Method != "":
			wg.Add(1)
			go func() {
				defer wg.Done()
				p.handle(ctx, m)
			}()
		case m.ID != nil:
			p.mu.Lock()
			ch, ok := p.pending[*m.ID]
			delete(p.pending, *m.ID)
			p.mu.Unlock()
			if ok {
				ch <- m
			}
		}
	}
}

func (p *Peer) handle(ctx context.Context, m Message) {
	if p.handler == nil {
		if m.ID != nil {
			_ = p.reply(*m.ID, nil, &Error{Code: CodeMethodNotFound, Message: "no methods"})
		}
		return
	}
	res, err := p.handler(ctx, m.Method, m.Params)
	if m.ID == nil {
		return
	}
	if err != nil {
		var e *Error
		if !errors.As(err, &e) {
			e = &Error{Code: CodeInternal, Message: err.Error()}
		}
		_ = p.reply(*m.ID, nil, e)
		return
	}
	_ = p.reply(*m.ID, res, nil)
}

func (p *Peer) reply(id int64, res any, e *Error) error {
	m := Message{JSONRPC: "2.0", ID: &id, Error: e}
	if e == nil {
		raw, err := json.Marshal(res)
		if err != nil {
			m.Error = &Error{Code: CodeInternal, Message: "encode result: " + err.Error()}
		} else {
			m.Result = raw
		}
	}
	return p.send(m)
}

func (p *Peer) send(m Message) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(raw) > MaxMessage {
		return fmt.Errorf("message larger than %d bytes", MaxMessage)
	}
	p.wmu.Lock()
	defer p.wmu.Unlock()
	_, err = p.w.Write(append(raw, '\n'))
	return err
}

// Call sends a request and waits for its response, decoding the result into
// result (if not nil). An error response is returned as *Error.
func (p *Peer) Call(ctx context.Context, method string, params, result any) error {
	raw, err := json.Marshal(params)
	if err != nil {
		return fmt.Errorf("encode %s params: %w", method, err)
	}
	ch := make(chan Message, 1)
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return ErrClosed
	}
	p.nextID++
	id := p.nextID
	p.pending[id] = ch
	p.mu.Unlock()

	if err := p.send(Message{JSONRPC: "2.0", ID: &id, Method: method, Params: raw}); err != nil {
		p.drop(id)
		return fmt.Errorf("send %s: %w", method, err)
	}
	select {
	case <-ctx.Done():
		p.drop(id)
		return ctx.Err()
	case m, ok := <-ch:
		if !ok {
			return ErrClosed
		}
		if m.Error != nil {
			return m.Error
		}
		if result != nil {
			if err := json.Unmarshal(m.Result, result); err != nil {
				return fmt.Errorf("decode %s result: %w", method, err)
			}
		}
		return nil
	}
}

func (p *Peer) drop(id int64) {
	p.mu.Lock()
	delete(p.pending, id)
	p.mu.Unlock()
}

func (p *Peer) closeAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for id, ch := range p.pending {
		close(ch)
		delete(p.pending, id)
	}
}
