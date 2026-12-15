package tui

import (
	"context"
	"errors"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/report"
)

// maxFollowLines bounds the lines a live log view keeps; older ones are dropped.
const maxFollowLines = 5000

// followBatch is the most lines one followLinesMsg carries, so a busy log
// redraws once per batch instead of once per line.
const followBatch = 500

// follow is a running live log view of one service. Its fields are set when
// it starts; the channels and cancel are shared by every copy of the Model.
type follow struct {
	gen     int
	service model.ServiceID
	lines   chan model.LogLine
	done    chan error
	cancel  context.CancelFunc
}

type followLinesMsg struct {
	gen   int
	lines []model.LogLine
}

type followEndMsg struct {
	gen   int
	lines []model.LogLine
	err   error
}

// startFollow starts following the selected service's logs.
func (m Model) startFollow() (Model, tea.Cmd) {
	svc, ok := m.service(m.selected())
	if !ok || m.opt.Follow == nil {
		return m, nil
	}
	m.stopFollow()
	m.followGen++
	ctx, cancel := context.WithCancel(m.ctx) //nolint:gosec // cancel is kept in follow and called by stopFollow; m.ctx ends on quit
	f := &follow{
		gen: m.followGen, service: svc.ID, cancel: cancel,
		lines: make(chan model.LogLine, followBatch), done: make(chan error, 1),
	}
	run, lines, done := m.opt.Follow, f.lines, f.done
	go func() {
		done <- run(ctx, svc, func(l model.LogLine) {
			select {
			case lines <- l:
			case <-ctx.Done():
			}
		})
	}()
	m.follow = f
	m.followed = nil
	m.followErr = nil
	m.followEnded, m.followUser = false, false
	m.refreshPage()
	m.pageAt = max(0, len(m.page)-m.bodyHeight()) // new lines appear at the bottom
	return m, f.wait()
}

// stopFollow ends the live view; lines already shown stay until the screen changes.
func (m *Model) stopFollow() {
	if m.follow == nil {
		return
	}
	m.follow.cancel()
	m.follow = nil
}

// clearFollow stops following and forgets the followed lines.
func (m *Model) clearFollow() {
	m.stopFollow()
	m.followed = nil
	m.followErr = nil
	m.followEnded, m.followUser = false, false
}

// wait returns the next batch of lines, or the end of the stream.
func (f *follow) wait() tea.Cmd {
	return func() tea.Msg {
		select {
		case l := <-f.lines:
			batch := []model.LogLine{l}
			for len(batch) < followBatch {
				select {
				case l := <-f.lines:
					batch = append(batch, l)
				default:
					return followLinesMsg{gen: f.gen, lines: batch}
				}
			}
			return followLinesMsg{gen: f.gen, lines: batch}
		case err := <-f.done:
			// emit sends before run returns: whatever is buffered came first.
			var rest []model.LogLine
			for {
				select {
				case l := <-f.lines:
					rest = append(rest, l)
				default:
					return followEndMsg{gen: f.gen, lines: rest, err: err}
				}
			}
		}
	}
}

func (m Model) onFollowLines(msg followLinesMsg) (Model, tea.Cmd) {
	if m.follow == nil || msg.gen != m.follow.gen {
		return m, nil
	}
	m.appendFollowed(msg.lines)
	return m, m.follow.wait()
}

func (m Model) onFollowEnd(msg followEndMsg) Model {
	if m.follow == nil || msg.gen != m.follow.gen {
		return m
	}
	m.follow = nil
	m.followEnded = true
	if msg.err != nil && !errors.Is(msg.err, context.Canceled) {
		m.followErr = msg.err
	}
	m.appendFollowed(msg.lines)
	return m
}

// appendFollowed adds lines and keeps the view at the bottom if it was there.
func (m *Model) appendFollowed(lines []model.LogLine) {
	atBottom := m.pageAt >= len(m.page)-m.bodyHeight()
	m.followed = append(m.followed, lines...)
	if n := len(m.followed) - maxFollowLines; n > 0 {
		m.followed = append([]model.LogLine(nil), m.followed[n:]...)
	}
	m.refreshPage()
	if atBottom {
		m.pageAt = max(0, len(m.page)-m.bodyHeight())
	}
}

// followText is the live part of the logs screen, below the collected lines.
func (m Model) followText() string {
	if m.follow == nil && !m.followEnded && len(m.followed) == 0 {
		return ""
	}
	var b strings.Builder
	switch {
	case m.follow != nil:
		b.WriteString("\n" + m.dim("── following live · new lines appear below · F stops ──") + "\n")
	case errors.Is(m.followErr, discovery.ErrFollowUnsupported):
		b.WriteString("\n" + m.dim("── live logs are only available for Docker containers ──") + "\n")
	case m.followErr != nil:
		b.WriteString("\n" + m.dim("── no live logs: "+m.followErr.Error()+" · F retries ──") + "\n")
	case m.followUser:
		b.WriteString("\n" + m.dim("── live logs stopped · F follows again ──") + "\n")
	default:
		b.WriteString("\n" + m.dim("── the log stream ended: the container stopped or restarted · F follows again ──") + "\n")
	}
	for _, l := range m.followed {
		b.WriteString("  " + report.LogLineText(l, m.opt.Style) + "\n")
	}
	return b.String()
}

// service returns the service with the given id from the report.
func (m Model) service(id model.ServiceID) (model.Service, bool) {
	for _, s := range m.report.Services {
		if s.ID == id {
			return s, true
		}
	}
	return model.Service{}, false
}
