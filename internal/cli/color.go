package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/stackdoctor/stackdoctor/internal/report"
)

// Colour modes for --color.
const (
	colorAuto   = "auto"
	colorAlways = "always"
	colorNever  = "never"
)

// styleFor decides whether output to w gets ANSI colour.
//
//   - never, or NO_COLOR set to anything (https://no-color.org), or TERM=dumb: plain
//   - always, or FORCE_COLOR / CLICOLOR_FORCE set: colour
//   - auto: colour only when w is a terminal (not a pipe, file or CI log)
func styleFor(mode string, w io.Writer, getenv func(string) string) (report.Style, error) {
	switch mode {
	case colorNever:
		return report.Style{}, nil
	case colorAlways:
		return report.Style{Color: true}, nil
	case colorAuto:
	default:
		return report.Style{}, usageError{fmt.Errorf("invalid --color %q (want auto, always or never)", mode)}
	}
	if getenv("NO_COLOR") != "" || getenv("TERM") == "dumb" {
		return report.Style{}, nil
	}
	if getenv("FORCE_COLOR") != "" || getenv("CLICOLOR_FORCE") != "" {
		return report.Style{Color: true}, nil
	}
	return report.Style{Color: isTerminal(w)}, nil
}

// isTerminal reports whether w is a character device (a TTY), without any
// dependency: pipes and regular files are not character devices.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
