package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/model"
)

// follower emits fixed lines, or fails with err.
type follower struct {
	name  string
	lines []string
	err   error
}

func (f follower) Name() string { return f.name }
func (follower) Applies(context.Context, model.Target, connection.Conn) (bool, []model.CapabilityGap, error) {
	return true, nil, nil
}

func (f follower) FollowLogs(_ context.Context, _ model.Target, _ connection.Conn, _ model.Service, emit func(model.LogLine)) error {
	for _, l := range f.lines {
		emit(model.LogLine{At: time.Unix(0, 0), Stream: "stdout", Text: l})
	}
	return f.err
}

var _ discovery.LogFollower = follower{}

func followed(t *testing.T, e *Engine, svc model.Service) ([]string, error) {
	t.Helper()
	var got []string
	err := e.FollowLogs(context.Background(), localTarget("a"), svc, func(l model.LogLine) { got = append(got, l.Text) })
	return got, err
}

func TestFollowLogsRedacts(t *testing.T) {
	t.Parallel()
	svc := model.Service{ID: model.MustServiceID("a", model.KindContainer, "api"), Target: "a", Name: "api", Kind: model.KindContainer}
	f := follower{name: "fake", lines: []string{
		"connecting with password=Hunter2x",
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEowIBAAKCAQEAsecretbody",
		"-----END RSA PRIVATE KEY-----",
		"ready",
	}}
	// A provider that cannot follow comes first and is skipped.
	e := New("test", []discovery.Provider{fakeProvider{}, follower{name: "other", err: discovery.ErrFollowUnsupported}, f})
	got, err := followed(t, e, svc)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(got, "\n")
	for _, secret := range []string{"Hunter2x", "MIIEowIBAAKCAQEAsecretbody"} {
		if strings.Contains(joined, secret) {
			t.Errorf("secret %q reached the follower output:\n%s", secret, joined)
		}
	}
	if len(got) != 5 || got[4] != "ready" {
		t.Errorf("lines = %q", got)
	}
}

func TestFollowLogsErrors(t *testing.T) {
	t.Parallel()
	svc := model.Service{ID: model.MustServiceID("a", model.KindContainer, "api"), Target: "a", Name: "api", Kind: model.KindContainer}

	if _, err := followed(t, New("test", []discovery.Provider{fakeProvider{}}), svc); !errors.Is(err, discovery.ErrFollowUnsupported) {
		t.Errorf("no follower: %v, want ErrFollowUnsupported", err)
	}
	failing := follower{name: "fake", err: errors.New("stream broke: token=abcdef123456")}
	_, err := followed(t, New("test", []discovery.Provider{failing}), svc)
	if err == nil || strings.Contains(err.Error(), "abcdef123456") {
		t.Errorf("error = %v, want a redacted error", err)
	}
	other := svc
	other.Target = "b"
	if _, err := followed(t, New("test", []discovery.Provider{follower{name: "fake"}}), other); err == nil {
		t.Error("a service of another target must be refused")
	}
	down := New("test", []discovery.Provider{follower{name: "fake"}}, WithOpener(func(context.Context, model.Target) (connection.Conn, error) {
		return nil, errors.New("ssh: handshake failed")
	}))
	if _, err := followed(t, down, svc); err == nil || !strings.Contains(err.Error(), "connect to a") {
		t.Errorf("connect failure = %v", err)
	}
}
