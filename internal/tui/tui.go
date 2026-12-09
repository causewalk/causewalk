// Package tui is the interactive terminal frontend (Bubble Tea). It holds view
// state only: what is selected, which screen is open, how far a page is
// scrolled. Data comes from the engine through Options.Load and is rendered by
// the report package, so the TUI shows exactly what `diagnose` would.
package tui

import (
	"context"
	"errors"
	"io"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/stackdoctor/stackdoctor/internal/model"
	"github.com/stackdoctor/stackdoctor/internal/report"
)

// Options configures the TUI.
type Options struct {
	// Load runs a diagnosis. It is called asynchronously at start and on
	// rescan, and must respect ctx (quitting cancels it).
	Load func(ctx context.Context) (model.Report, error)
	// RulesChecked is shown in the diagnosis view.
	RulesChecked int
	// Style colours the rendered report; the zero value is plain text.
	Style report.Style
	// Now is the clock for ages ("running 3h"); defaults to time.Now.
	Now func() time.Time
	// Window is the log/event window, shown in the header.
	Window time.Duration
}

// Run starts the TUI on in/out and blocks until the user quits.
func Run(ctx context.Context, in io.Reader, out io.Writer, opt Options) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p := tea.NewProgram(New(ctx, opt), tea.WithContext(ctx), tea.WithInput(in), tea.WithOutput(out))
	_, err := p.Run()
	if errors.Is(err, tea.ErrProgramKilled) && ctx.Err() != nil {
		return nil
	}
	return err
}
