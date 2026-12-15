package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/model"
)

// fakeFollow emits lines for the service it is asked about, then waits for
// cancellation, or fails with err straight away.
type fakeFollow struct {
	lines    []string
	err      error
	asked    chan model.ServiceID
	canceled chan struct{}
}

func newFakeFollow(err error, lines ...string) *fakeFollow {
	return &fakeFollow{lines: lines, err: err, asked: make(chan model.ServiceID, 4), canceled: make(chan struct{}, 4)}
}

func (f *fakeFollow) run(ctx context.Context, svc model.Service, emit func(model.LogLine)) error {
	f.asked <- svc.ID
	if f.err != nil {
		return f.err
	}
	for _, l := range f.lines {
		emit(model.LogLine{At: testNow.Add(time.Minute), Stream: "stdout", Text: l})
	}
	<-ctx.Done()
	f.canceled <- struct{}{}
	return ctx.Err()
}

func followHarness(t *testing.T, follow func(context.Context, model.Service, func(model.LogLine)) error) *harness {
	t.Helper()
	h := &harness{t: t}
	h.m = New(context.Background(), Options{
		Load:   func(context.Context) (model.Report, error) { h.loads++; return fixture(t), nil },
		Now:    func() time.Time { return testNow },
		Follow: follow,
	})
	h.send(tea.WindowSizeMsg{Width: 120, Height: 30})
	h.run(h.m.Init())
	h.press("down", "down", "l") // redis logs
	wantContains(t, h.screen(), "Logs · redis")
	return h
}

// feed runs a follow command and hands its message back to the model.
func (h *harness) feed(cmd tea.Cmd) tea.Cmd {
	h.t.Helper()
	if cmd == nil {
		h.t.Fatal("expected a follow command")
	}
	return h.send(cmd())
}

func TestFollowLogs(t *testing.T) {
	t.Parallel()
	f := newFakeFollow(nil, "Ready to accept connections tcp", "Background saving started")
	h := followHarness(t, f.run)
	wantContains(t, h.screen(), "F follow live")

	next := h.feed(h.send(key("F")))
	if got := <-f.asked; got != "prod/container/shop-redis-1" {
		t.Errorf("followed %s, want the selected service", got)
	}
	// Lines arrive in batches; the second may come in its own.
	if !strings.Contains(h.screen(), "Background saving started") {
		next = h.feed(next)
	}
	s := h.screen()
	wantContains(t, s, "● live", "following live", "Bad file format", // collected lines stay above
		"Dec 09 10:01:00 Ready to accept connections tcp", "Background saving started")
	if next == nil {
		t.Error("following must wait for the next lines")
	}

	h.send(key("F")) // stop
	<-f.canceled
	s = h.screen()
	wantContains(t, s, "live logs stopped", "Background saving started")
	if strings.Contains(s, "● live") {
		t.Error("header still says live after stopping")
	}

	// Leaving the logs screen forgets the followed lines.
	h.press("esc", "l")
	if strings.Contains(h.screen(), "Background saving started") {
		t.Error("followed lines survived leaving the logs screen")
	}
}

func TestFollowStopsWhenLeaving(t *testing.T) {
	t.Parallel()
	f := newFakeFollow(nil, "line")
	h := followHarness(t, f.run)
	h.feed(h.send(key("F")))
	h.press("S") // services screen
	<-f.canceled
	if h.m.follow != nil {
		t.Error("follow still running after leaving the logs screen")
	}
}

func TestFollowUnsupportedAndFailed(t *testing.T) {
	t.Parallel()
	h := followHarness(t, newFakeFollow(discovery.ErrFollowUnsupported).run)
	h.feed(h.send(key("F")))
	wantContains(t, h.screen(), "only available for Docker containers")

	h = followHarness(t, newFakeFollow(context.DeadlineExceeded).run)
	h.feed(h.send(key("F")))
	wantContains(t, h.screen(), "no live logs: context deadline exceeded", "F retries")
}

// The daemon ends the stream (the container stopped): say so, unlike F.
func TestFollowStreamEnds(t *testing.T) {
	t.Parallel()
	ended := func(_ context.Context, _ model.Service, emit func(model.LogLine)) error {
		emit(model.LogLine{At: testNow, Stream: "stdout", Text: "shutting down"})
		return nil
	}
	h := followHarness(t, ended)
	cmd := h.feed(h.send(key("F")))
	if !strings.Contains(h.screen(), "the log stream ended") {
		h.feed(cmd) // the line and the end may come apart
	}
	s := h.screen()
	wantContains(t, s, "shutting down", "the log stream ended: the container stopped or restarted")
	if strings.Contains(s, "live logs stopped") || strings.Contains(s, "● live") {
		t.Errorf("an ended stream must not look stopped by the user or live:\n%s", s)
	}
}

func TestFollowHiddenWithoutFollower(t *testing.T) {
	t.Parallel()
	h := followHarness(t, nil)
	if cmd := h.send(key("F")); cmd != nil {
		t.Error("F must do nothing without a follower")
	}
	if strings.Contains(h.screen(), "F follow") {
		t.Error("footer offers F without a follower")
	}
}

// The logs screen opens at the newest lines, where following continues.
func TestLogsOpenAtNewest(t *testing.T) {
	t.Parallel()
	r := fixture(t)
	redis := sid(t, model.KindContainer, "shop-redis-1")
	var lines []model.LogLine
	for i := range 100 {
		lines = append(lines, model.LogLine{At: testNow.Add(time.Duration(i-100) * time.Second), Stream: "stdout", Text: fmt.Sprintf("line %03d", i)})
	}
	for i, o := range r.Observations {
		if o.Kind == model.ObsContainerLogs && o.Service == redis {
			r.Observations[i] = obs(t, model.ObsContainerLogs, redis, model.ContainerLogs{Lines: lines})
		}
	}
	h := newHarness(t, r, nil)
	h.press("down", "down", "l")
	s := h.screen()
	wantContains(t, s, "· logs", "line 099") // the title has scrolled up
	if strings.Contains(s, "line 000") {
		t.Errorf("logs opened at the oldest line:\n%s", s)
	}
	h.press("g")
	wantContains(t, h.screen(), "Logs · redis", "line 000")
}
