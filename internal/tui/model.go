package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/report"
)

// screen is what fills the main area.
type screen int

const (
	screenServices screen = iota // tree + preview of the selected service
	screenDetail                 // full detail of one service
	screenLogs                   // all collected logs of one service
	screenFindings               // the diagnosis, as `causewalk diagnose` prints it
	screenGraph                  // the dependency graph, as `causewalk graph --evidence` prints it
)

// previewLogLines is how many log lines the preview and detail screens show.
const (
	previewLogLines = 5
	detailLogLines  = 20
)

type loadedMsg struct {
	gen    int
	report model.Report
	err    error
	at     time.Time
}

type tickMsg struct{ gen int }

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// Model is the Bubble Tea model. Exported for tests through New.
type Model struct {
	ctx context.Context
	opt Options

	width, height int

	loading  bool
	loadGen  int // ignores ticks and results from a superseded load
	frame    int
	err      error
	report   model.Report
	loadedAt time.Time

	outline []report.OutlineEntry
	cursor  int // index into outline; always a service row when one exists
	treeTop int // first visible outline row

	screen screen
	help   bool
	page   []string // wrapped lines of the current page screen
	pageAt int      // first visible page line

	// Live logs of the service on the logs screen (follow.go).
	follow      *follow // nil when not following
	followGen   int     // ignores messages of a stopped follow
	followed    []model.LogLine
	followErr   error
	followEnded bool // the stream ended: by F, or by the daemon (followUser false)
	followUser  bool // the user stopped it with F
}

// New returns the initial model; Init starts the first load.
func New(ctx context.Context, opt Options) Model {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	// The first load is already under way when the program starts (Init).
	return Model{ctx: ctx, opt: opt, width: 80, height: 24, loading: true, loadGen: 1}
}

// Init starts the first load.
func (m Model) Init() tea.Cmd { return m.loadCmd() }

func (m Model) startLoad() (Model, tea.Cmd) {
	m.loading = true
	m.err = nil
	m.loadGen++
	return m, m.loadCmd()
}

func (m Model) loadCmd() tea.Cmd {
	gen, ctx, load, now := m.loadGen, m.ctx, m.opt.Load, m.opt.Now
	run := func() tea.Msg {
		r, err := load(ctx)
		return loadedMsg{gen: gen, report: r, err: err, at: now()}
	}
	return tea.Batch(run, tick(gen))
}

func tick(gen int) tea.Cmd {
	return tea.Tick(100*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{gen: gen} })
}

// Update handles input and load results.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.refreshPage()
		m.scrollTree()
		return m, nil
	case tickMsg:
		if !m.loading || msg.gen != m.loadGen {
			return m, nil
		}
		m.frame++
		return m, tick(msg.gen)
	case loadedMsg:
		if msg.gen != m.loadGen {
			return m, nil
		}
		return m.loaded(msg), nil
	case followLinesMsg:
		return m.onFollowLines(msg)
	case followEndMsg:
		return m.onFollowEnd(msg), nil
	case tea.KeyPressMsg:
		screen, selected := m.screen, m.selected()
		next, cmd := m.key(msg)
		nm := next.(Model)
		// Live logs belong to one service's logs screen: leaving it ends them.
		if nm.screen != screenLogs || nm.selected() != selected || (screen != screenLogs && nm.screen == screenLogs) {
			if nm.follow != nil || nm.followEnded || len(nm.followed) > 0 {
				nm.clearFollow()
				nm.refreshPage()
			}
		}
		return nm, cmd
	}
	return m, nil
}

func (m Model) loaded(msg loadedMsg) Model {
	m.loading = false
	// The new scan's logs replace what was followed so far.
	m.clearFollow()
	m.err = msg.err
	if msg.err != nil {
		return m
	}
	var selected model.ServiceID
	if m.cursor < len(m.outline) {
		selected = m.outline[m.cursor].Service
	}
	m.report = msg.report
	m.loadedAt = msg.at
	m.outline = report.Outline(m.report, report.TextOptions{Now: msg.at, Style: m.opt.Style})
	m.cursor = m.firstService()
	for i, e := range m.outline {
		if selected != "" && e.Service == selected {
			m.cursor = i
		}
	}
	m.scrollTree()
	m.refreshPage()
	return m
}

func (m Model) firstService() int {
	for i, e := range m.outline {
		if e.Service != "" {
			return i
		}
	}
	return 0
}

func (m Model) selected() model.ServiceID {
	if m.cursor < len(m.outline) {
		return m.outline[m.cursor].Service
	}
	return ""
}

func (m Model) key(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := k.String()
	if key == "ctrl+c" || key == "q" {
		return m, tea.Quit
	}
	if m.help {
		m.help = false // any key closes help
		return m, nil
	}
	if key == "?" {
		m.help = true
		return m, nil
	}
	if key == "r" && !m.loading {
		return m.startLoad()
	}
	if m.loadedAt.IsZero() || m.err != nil {
		return m, nil
	}

	switch key {
	case "S", "s":
		m.screen = screenServices
		return m, nil
	case "D", "d":
		m.open(screenFindings)
		return m, nil
	case "m":
		m.open(screenGraph)
		return m, nil
	}

	if m.screen == screenServices {
		switch key {
		case "up", "k":
			m.move(-1)
		case "down", "j":
			m.move(1)
		case "pgup":
			m.move(-m.bodyHeight())
		case "pgdown":
			m.move(m.bodyHeight())
		case "home", "g":
			m.move(-len(m.outline))
		case "end", "G":
			m.move(len(m.outline))
		case "enter", "right":
			if m.selected() != "" {
				m.open(screenDetail)
			}
		case "l":
			if m.selected() != "" {
				m.open(screenLogs)
			}
		}
		return m, nil
	}

	if key == "F" && m.screen == screenLogs && m.opt.Follow != nil {
		if m.follow != nil {
			m.stopFollow()
			m.followEnded, m.followUser = true, true
			m.refreshPage()
			return m, nil
		}
		return m.startFollow()
	}

	switch key {
	case "esc", "backspace", "left":
		if m.screen == screenLogs {
			m.open(screenDetail)
		} else {
			m.screen = screenServices
		}
	case "l":
		if m.screen == screenDetail {
			m.open(screenLogs)
		}
	case "up", "k":
		m.scrollPage(-1)
	case "down", "j":
		m.scrollPage(1)
	case "pgup", "b":
		m.scrollPage(-m.bodyHeight())
	case "pgdown", "space", " ", "f":
		m.scrollPage(m.bodyHeight())
	case "home", "g":
		m.pageAt = 0
	case "end", "G":
		m.scrollPage(len(m.page))
	}
	return m, nil
}

// move moves the cursor by delta service rows, skipping headings.
func (m *Model) move(delta int) {
	var rows []int
	cur := 0
	for i, e := range m.outline {
		if e.Service == "" {
			continue
		}
		if i == m.cursor {
			cur = len(rows)
		}
		rows = append(rows, i)
	}
	if len(rows) == 0 {
		return
	}
	m.cursor = rows[min(max(cur+delta, 0), len(rows)-1)]
	m.scrollTree()
}

func (m *Model) scrollTree() {
	h := m.bodyHeight()
	if m.cursor < m.treeTop {
		m.treeTop = m.cursor
		// show the heading of the first group too
		for m.treeTop > 0 && m.outline[m.treeTop-1].Service == "" {
			m.treeTop--
		}
	}
	if m.cursor >= m.treeTop+h {
		m.treeTop = m.cursor - h + 1
	}
	m.treeTop = max(0, min(m.treeTop, len(m.outline)-h))
}

func (m *Model) open(s screen) {
	m.screen = s
	m.pageAt = 0
	m.refreshPage()
	if s == screenLogs {
		m.pageAt = max(0, len(m.page)-m.bodyHeight()) // newest lines first in view
	}
}

func (m *Model) scrollPage(delta int) {
	m.pageAt = max(0, min(m.pageAt+delta, len(m.page)-m.bodyHeight()))
}

// refreshPage renders the page of the current screen at the current width.
func (m *Model) refreshPage() {
	if m.screen == screenServices || m.loadedAt.IsZero() {
		m.page = nil
		return
	}
	var b strings.Builder
	sopt := report.ServiceOptions{Now: m.loadedAt, Style: m.opt.Style, LogLines: detailLogLines}
	switch m.screen {
	case screenDetail:
		_ = report.ServiceText(&b, m.report, m.selected(), sopt)
		b.WriteString("\n" + m.dim("l: all logs · Esc: back") + "\n")
	case screenLogs:
		_ = report.LogsText(&b, m.report, m.selected(), sopt)
		b.WriteString(m.followText())
	case screenFindings:
		_ = report.DiagnoseText(&b, m.report, report.DiagnoseOptions{
			Now: m.loadedAt, Style: m.opt.Style, RulesChecked: m.opt.RulesChecked,
		})
	case screenGraph:
		_ = report.GraphTree(&b, m.report, report.GraphOptions{Style: m.opt.Style, Evidence: true})
	}
	m.page = wrap(b.String(), m.width)
	m.scrollPage(0)
}

// bodyHeight is the number of rows between header and footer.
func (m Model) bodyHeight() int { return max(1, m.height-2) }

// View renders the whole screen.
func (m Model) View() tea.View {
	var body string
	switch {
	case m.help:
		body = m.helpView()
	case m.err != nil:
		body = m.centered("✗ " + m.err.Error() + "\n\nr: retry · q: quit")
	case m.loadedAt.IsZero():
		body = m.centered(spinnerFrames[m.frame%len(spinnerFrames)] + " Scanning targets…")
	case m.screen == screenServices:
		body = m.servicesView()
	default:
		body = m.pageView()
	}
	lines := strings.Split(body, "\n")
	lines = fit(lines, m.bodyHeight())
	v := tea.NewView(m.header() + "\n" + strings.Join(lines, "\n") + "\n" + m.footer())
	v.AltScreen = true
	v.WindowTitle = "Causewalk"
	return v
}

func (m Model) header() string {
	title := "Causewalk"
	switch m.screen {
	case screenDetail:
		title += " · service"
	case screenLogs:
		title += " · logs"
	case screenFindings:
		title += " · diagnosis"
	case screenGraph:
		title += " · dependencies"
	}
	var parts []string
	if !m.loadedAt.IsZero() {
		if m.report.Environment != "" {
			parts = append(parts, "env "+m.report.Environment)
		}
		if _, _, failed := report.TargetStatus(m.report); len(failed) > 0 {
			parts = append(parts, fmt.Sprintf("%d/%d targets failed", len(failed), len(m.report.Targets)))
		}
		parts = append(parts, fmt.Sprintf("%d services", len(m.report.Services)),
			report.FindingCounts(m.report.Findings, m.opt.Style))
		if n := len(m.report.Gaps); n > 0 {
			parts = append(parts, fmt.Sprintf("%d not checked", n))
		}
		if m.opt.Window > 0 {
			parts = append(parts, "window "+m.opt.Window.String())
		}
		parts = append(parts, "scanned "+m.loadedAt.Format("15:04:05"))
	}
	if m.follow != nil {
		parts = append(parts, "● live")
	}
	if m.loading && !m.loadedAt.IsZero() {
		parts = append(parts, spinnerFrames[m.frame%len(spinnerFrames)]+" rescanning…")
	}
	line := m.bold(title)
	if len(parts) > 0 {
		line += "  " + strings.Join(parts, m.dim(" · "))
	}
	return ansi.Truncate(line, m.width, "…")
}

func (m Model) footer() string {
	var keys string
	switch m.screen {
	case screenServices:
		keys = "↑↓ move · Enter details · l logs · D diagnosis · m dependencies · r rescan · ? help · q quit"
	case screenLogs:
		keys = "↑↓ scroll · Esc back · S services · D diagnosis · ? help · q quit"
		if m.opt.Follow != nil {
			keys = "↑↓ scroll · F follow live · Esc back · S services · D diagnosis · ? help · q quit"
		}
	default:
		keys = "↑↓ scroll · Esc back · l logs · S services · D diagnosis · r rescan · ? help · q quit"
	}
	return m.dim(ansi.Truncate(keys, m.width, "…"))
}

func (m Model) servicesView() string {
	h := m.bodyHeight()
	if len(m.outline) == 0 {
		return "No targets scanned."
	}
	treeW := 0
	for _, e := range m.outline {
		treeW = max(treeW, 2*e.Depth+ansi.StringWidth(e.Text)+2)
	}
	treeW = min(treeW, max(24, m.width*2/5))

	var tree []string
	for i := m.treeTop; i < len(m.outline) && len(tree) < h; i++ {
		e := m.outline[i]
		text := ansi.Truncate(strings.Repeat("  ", e.Depth)+e.Text, treeW-1, "…")
		if i == m.cursor {
			text = lipgloss.NewStyle().Reverse(true).Render(ansi.Strip(text))
		}
		tree = append(tree, pad(text, treeW))
	}
	tree = fit(tree, h)
	for i := range tree {
		tree[i] = pad(tree[i], treeW)
	}

	previewW := m.width - treeW - 2
	var preview []string
	if id := m.selected(); id != "" && previewW > 10 {
		var b strings.Builder
		_ = report.ServiceText(&b, m.report, id, report.ServiceOptions{
			Now: m.loadedAt, Style: m.opt.Style, LogLines: previewLogLines,
		})
		preview = wrap(b.String(), previewW)
	} else if previewW > 10 {
		// Nothing to select (every target failed, or nothing found): show why.
		var b strings.Builder
		_ = report.DiagnoseText(&b, m.report, report.DiagnoseOptions{
			Now: m.loadedAt, Style: m.opt.Style, RulesChecked: m.opt.RulesChecked,
		})
		preview = wrap(b.String(), previewW)
	}
	if len(preview) > h {
		preview = append(preview[:h-1], m.dim("… Enter for everything"))
	}

	out := make([]string, h)
	for i := range out {
		right := ""
		if i < len(preview) {
			right = preview[i]
		}
		out[i] = tree[i] + m.dim("│") + " " + right
	}
	return strings.Join(out, "\n")
}

func (m Model) pageView() string {
	h := m.bodyHeight()
	end := min(m.pageAt+h, len(m.page))
	visible := append([]string(nil), m.page[m.pageAt:end]...)
	if len(m.page) > h && end < len(m.page) && len(visible) > 0 {
		visible[len(visible)-1] = m.dim(fmt.Sprintf("── %d%% · more below ──", 100*end/len(m.page)))
	}
	return strings.Join(visible, "\n")
}

func (m Model) helpView() string {
	rows := [][2]string{
		{"↑ ↓  k j", "move / scroll"},
		{"PgUp PgDn  g G", "page / top / bottom"},
		{"Enter", "service details: state, dependencies, findings, recent logs"},
		{"l", "all collected logs of the service, opened at the newest lines"},
		{"F", "on the logs screen: follow new log lines live, F again stops (Docker containers)"},
		{"D", "diagnosis: root-cause candidates, as `causewalk diagnose` prints them"},
		{"m", "dependency map: entry points down to what they depend on, with source, confidence and findings"},
		{"S", "services tree"},
		{"Esc", "back"},
		{"r", "scan and diagnose again"},
		{"?", "this help"},
		{"q  Ctrl+C", "quit"},
	}
	var b strings.Builder
	b.WriteString(m.bold("Keys") + "\n\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "  %-16s %s\n", r[0], r[1])
	}
	b.WriteString("\n" + m.dim("Markers: ‼ critical  ✗ error  ! warning  i info") + "\n")
	b.WriteString(m.dim("Causewalk is read-only: nothing here changes your targets. Findings are candidates; verify before acting.") + "\n\n")
	b.WriteString(m.dim("Press any key to close."))
	return strings.Join(wrap(b.String(), m.width), "\n")
}

func (m Model) centered(text string) string {
	lines := wrap(text, m.width-4)
	top := max(0, (m.bodyHeight()-len(lines))/2)
	return strings.Repeat("\n", top) + "  " + strings.Join(lines, "\n  ")
}

func (m Model) bold(s string) string {
	if !m.opt.Style.Color {
		return s
	}
	return lipgloss.NewStyle().Bold(true).Render(s)
}

func (m Model) dim(s string) string {
	if !m.opt.Style.Color {
		return s
	}
	return lipgloss.NewStyle().Faint(true).Render(s)
}

// wrap splits text into lines no wider than width, keeping ANSI styles.
func wrap(text string, width int) []string {
	text = strings.TrimRight(text, "\n")
	width = max(width, 10)
	var out []string
	for _, l := range strings.Split(text, "\n") {
		out = append(out, strings.Split(ansi.Wrap(l, width, ""), "\n")...)
	}
	return out
}

// fit pads or cuts lines to exactly n.
func fit(lines []string, n int) []string {
	if len(lines) > n {
		return lines[:n]
	}
	for len(lines) < n {
		lines = append(lines, "")
	}
	return lines
}

func pad(s string, w int) string {
	return s + strings.Repeat(" ", max(0, w-ansi.StringWidth(s)))
}
