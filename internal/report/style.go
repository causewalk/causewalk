package report

import (
	"strings"
	"time"
	"unicode/utf8"

	"github.com/causewalk/causewalk/internal/model"
)

// Style adds ANSI colour to terminal output. The zero value is plain text,
// which is what pipes, files and CI logs get (see cli's --color handling).
type Style struct {
	Color bool
	// Location is the time zone log times are shown in; nil keeps the zone
	// they were recorded in (UTC for Docker). The TUI uses the local zone.
	Location *time.Location
}

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiCyan   = "\x1b[36m"
)

func (s Style) wrap(code, text string) string {
	if !s.Color || text == "" {
		return text
	}
	return code + text + ansiReset
}

// bold, dim, red, green, yellow and cyan wrap text in the colour when enabled.
func (s Style) bold(t string) string   { return s.wrap(ansiBold, t) }
func (s Style) dim(t string) string    { return s.wrap(ansiDim, t) }
func (s Style) red(t string) string    { return s.wrap(ansiRed, t) }
func (s Style) green(t string) string  { return s.wrap(ansiGreen, t) }
func (s Style) yellow(t string) string { return s.wrap(ansiYellow, t) }
func (s Style) cyan(t string) string   { return s.wrap(ansiCyan, t) }

// severity renders a severity label in upper case with its colour.
func (s Style) severity(sev model.Severity) string {
	label := strings.ToUpper(string(sev))
	switch sev {
	case model.SeverityCritical:
		return s.wrap(ansiBold+ansiRed, label)
	case model.SeverityError:
		return s.red(label)
	case model.SeverityWarning:
		return s.yellow(label)
	default:
		return s.cyan(label)
	}
}

// colorFor colours text with the colour of a severity.
func (s Style) colorFor(sev model.Severity, text string) string {
	switch sev {
	case model.SeverityCritical:
		return s.wrap(ansiBold+ansiRed, text)
	case model.SeverityError:
		return s.red(text)
	case model.SeverityWarning:
		return s.yellow(text)
	default:
		return s.cyan(text)
	}
}

// marker is a one-character severity sign for lists, readable without colour.
func (s Style) marker(sev model.Severity) string {
	switch sev {
	case model.SeverityCritical:
		return s.colorFor(sev, "‼")
	case model.SeverityError:
		return s.colorFor(sev, "✗")
	case model.SeverityWarning:
		return s.colorFor(sev, "!")
	default:
		return s.colorFor(sev, "i")
	}
}

// ok and fail are the ✓ / ✗ markers.
func (s Style) ok() string   { return s.green("✓") }
func (s Style) fail() string { return s.red("✗") }

// visibleWidth is the display width of text without ANSI escape sequences.
// Every rune counts as one column, which holds for the symbols we print.
func visibleWidth(text string) int {
	n := 0
	for i := 0; i < len(text); {
		if text[i] == 0x1b { // skip "\x1b[...m"
			j := strings.IndexByte(text[i:], 'm')
			if j < 0 {
				break
			}
			i += j + 1
			continue
		}
		_, size := utf8.DecodeRuneInString(text[i:])
		i += size
		n++
	}
	return n
}

// columns renders rows as left-aligned columns separated by two spaces,
// measuring visible width so coloured cells line up. text/tabwriter counts the
// escape bytes and would misalign them.
func columns(rows [][]string, indent string) []string {
	widths := map[int]int{}
	for _, r := range rows {
		for i, c := range r {
			widths[i] = max(widths[i], visibleWidth(c))
		}
	}
	out := make([]string, len(rows))
	for ri, r := range rows {
		var b strings.Builder
		b.WriteString(indent)
		for i, c := range r {
			b.WriteString(c)
			if i < len(r)-1 {
				b.WriteString(strings.Repeat(" ", widths[i]-visibleWidth(c)+2))
			}
		}
		out[ri] = b.String()
	}
	return out
}
