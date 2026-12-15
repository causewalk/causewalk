package docker

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// maxLineBytes truncates very long log lines (stack traces stay readable, binary junk does not explode).
const maxLineBytes = 4096

// RawLogLine is a log line as returned by the daemon (not yet redacted).
type RawLogLine struct {
	At     time.Time
	Stream string
	Text   string
}

// ContainerLogs returns up to tail lines logged since the given time.
// tty must match the container's Config.Tty: TTY containers return a raw stream,
// others a multiplexed stdout/stderr stream.
func (c *Client) ContainerLogs(ctx context.Context, id string, tty bool, tail int, since time.Time) ([]RawLogLine, error) {
	if id == "" || strings.ContainsAny(id, "/?#") {
		return nil, fmt.Errorf("invalid container id %q", id)
	}
	q := url.Values{}
	q.Set("stdout", "1")
	q.Set("stderr", "1")
	q.Set("timestamps", "1")
	q.Set("tail", strconv.Itoa(tail))
	if !since.IsZero() {
		q.Set("since", strconv.FormatInt(since.Unix(), 10))
	}
	body, err := c.getStream(ctx, "/containers/"+id+"/logs", q)
	if err != nil {
		return nil, err
	}
	defer body.Close()

	var lines []RawLogLine
	emit := func(stream, line string) {
		lines = append(lines, parseLogLine(stream, line))
	}
	if tty {
		err = splitLines(body, func(l string) { emit("stdout", l) })
	} else {
		err = demux(body, emit)
	}
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return lines, fmt.Errorf("read logs: %w", err)
	}
	return lines, nil
}

// FollowContainerLogs streams lines the container logs from now on (GET
// /containers/{id}/logs with follow=1 and tail=0; it only reads) until ctx is
// cancelled or the container stops. id may be a container name. tty must match
// the container's Config.Tty. A cancelled ctx is a normal end: it returns nil.
func (c *Client) FollowContainerLogs(ctx context.Context, id string, tty bool, emit func(RawLogLine)) error {
	if id == "" || strings.ContainsAny(id, "/?#") {
		return fmt.Errorf("invalid container id %q", id)
	}
	q := url.Values{}
	q.Set("stdout", "1")
	q.Set("stderr", "1")
	q.Set("timestamps", "1")
	q.Set("follow", "1")
	q.Set("tail", "0")
	// A followed log has no natural end, so no total size limit; every frame
	// is still bounded (demux) and every line truncated (parseLogLine).
	body, err := c.openStream(ctx, "/containers/"+id+"/logs", q, -1)
	if err != nil {
		return err
	}
	defer body.Close() // the request's ctx also ends a pending read

	out := func(stream, line string) { emit(parseLogLine(stream, line)) }
	if tty {
		err = splitLines(body, func(l string) { out("stdout", l) })
	} else {
		err = demux(body, out)
	}
	switch {
	case ctx.Err() != nil:
		return nil
	case err != nil && !errors.Is(err, io.ErrUnexpectedEOF):
		return fmt.Errorf("follow logs: %w", err)
	}
	return nil
}

// demux reads Docker's multiplexed stream: frames of an 8-byte header
// [stream, 0, 0, 0, size uint32 BE] followed by size bytes. A line may span frames.
func demux(r io.Reader, emit func(stream, line string)) error {
	br := bufio.NewReader(r)
	var hdr [8]byte
	partial := map[string]*strings.Builder{"stdout": {}, "stderr": {}}
	flush := func(stream string, final bool) {
		b := partial[stream]
		s := b.String()
		for {
			i := strings.IndexByte(s, '\n')
			if i < 0 {
				break
			}
			emit(stream, s[:i])
			s = s[i+1:]
		}
		if final && s != "" {
			emit(stream, s)
			s = ""
		}
		b.Reset()
		b.WriteString(s)
	}
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			flush("stdout", true)
			flush("stderr", true)
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		stream := "stdout"
		switch hdr[0] {
		case 0, 1:
		case 2:
			stream = "stderr"
		default:
			return fmt.Errorf("invalid log stream header %v", hdr)
		}
		size := binary.BigEndian.Uint32(hdr[4:])
		if size > maxResponseBytes {
			return fmt.Errorf("log frame too large (%d bytes)", size)
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(br, buf); err != nil {
			flush("stdout", true)
			flush("stderr", true)
			return err
		}
		_, _ = partial[stream].Write(buf) // strings.Builder.Write never fails
		flush(stream, false)
	}
}

func splitLines(r io.Reader, emit func(string)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), maxResponseBytes)
	for sc.Scan() {
		emit(sc.Text())
	}
	return sc.Err()
}

// parseLogLine splits the RFC 3339 timestamp Docker prepends with timestamps=1.
func parseLogLine(stream, line string) RawLogLine {
	line = strings.TrimSuffix(line, "\r")
	l := RawLogLine{Stream: stream, Text: line}
	if ts, rest, ok := strings.Cut(line, " "); ok {
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			l.At, l.Text = t.UTC(), rest
		}
	}
	l.Text = truncateUTF8(l.Text, maxLineBytes)
	return l
}

func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) && len(s) > 0 {
		s = s[:len(s)-1]
	}
	return s + "…"
}

// Event is a Docker event (subset).
type Event struct {
	Type   string `json:"Type"`
	Action string `json:"Action"`
	Actor  struct {
		ID         string            `json:"ID"`
		Attributes map[string]string `json:"Attributes"`
	} `json:"Actor"`
	Time     int64 `json:"time"`
	TimeNano int64 `json:"timeNano"`
}

// containerEventActions are the lifecycle events Causewalk keeps.
// health_status events carry the status after a colon ("health_status: unhealthy").
var containerEventActions = []string{"start", "restart", "die", "oom", "kill", "stop", "health_status"}

// IsLifecycleAction reports whether a container event action is one we keep.
func IsLifecycleAction(action string) bool {
	base, _, _ := strings.Cut(action, ":")
	for _, a := range containerEventActions {
		if base == a {
			return true
		}
	}
	return false
}

// DaemonEventBuffer is how many recent events dockerd keeps for replay
// (moby daemon/events: eventsLimit). Older events are gone, whatever "since" says.
const DaemonEventBuffer = 256

// EventReplay is the result of replaying past container events.
type EventReplay struct {
	// Events are lifecycle events only (see IsLifecycleAction).
	Events []Event
	// Raw is how many container events the daemon returned before filtering.
	Raw int
	// Oldest is the time of the oldest returned event (zero if none).
	Oldest time.Time
}

// ContainerEvents replays container events in [since, until]. With until set the
// daemon replays from its buffer and closes the stream.
//
// No server-side "event" filter is used on purpose: we need the raw count to tell
// whether the daemon's replay buffer overflowed (healthchecks alone produce three
// exec_* events per probe), i.e. whether the window is really covered.
func (c *Client) ContainerEvents(ctx context.Context, since, until time.Time) (EventReplay, error) {
	var out EventReplay
	filters, err := json.Marshal(map[string][]string{"type": {"container"}})
	if err != nil {
		return out, err
	}
	q := url.Values{}
	q.Set("since", strconv.FormatInt(since.Unix(), 10))
	q.Set("until", strconv.FormatInt(until.Unix(), 10))
	q.Set("filters", string(filters))
	body, err := c.getStream(ctx, "/events", q)
	if err != nil {
		return out, err
	}
	defer body.Close()

	dec := json.NewDecoder(body)
	for {
		var ev Event
		if err := dec.Decode(&ev); err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return out, fmt.Errorf("decode events: %w", err)
		}
		if ev.Type != "container" {
			continue
		}
		out.Raw++
		if at := ev.At(); out.Oldest.IsZero() || at.Before(out.Oldest) {
			out.Oldest = at
		}
		if IsLifecycleAction(ev.Action) {
			out.Events = append(out.Events, ev)
		}
	}
}

// At returns the event time.
func (e Event) At() time.Time {
	if e.TimeNano != 0 {
		return time.Unix(0, e.TimeNano).UTC()
	}
	return time.Unix(e.Time, 0).UTC()
}

// getStream issues a GET and returns the size-limited body on 200.
func (c *Client) getStream(ctx context.Context, path string, q url.Values) (io.ReadCloser, error) {
	return c.openStream(ctx, path, q, maxResponseBytes)
}

// openStream issues a GET and returns the body on 200, readable up to limit
// bytes (no limit if limit < 0).
func (c *Client) openStream(ctx context.Context, path string, q url.Values, limit int64) (io.ReadCloser, error) {
	resp, err := c.do(ctx, c.versioned(path), q)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		var apiErr struct {
			Message string `json:"message"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&apiErr)
		return nil, &APIError{Path: path, StatusCode: resp.StatusCode, Message: apiErr.Message}
	}
	if limit < 0 {
		return resp.Body, nil
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, limit), resp.Body}, nil
}
