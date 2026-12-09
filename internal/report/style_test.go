package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

func TestStylePlainByDefault(t *testing.T) {
	t.Parallel()
	var st Style
	if got := st.severity(model.SeverityCritical) + st.red("x") + st.ok(); got != "CRITICALx✓" {
		t.Errorf("zero Style must not emit escapes: %q", got)
	}
	st.Color = true
	if got := st.red("x"); got != "\x1b[31mx\x1b[0m" {
		t.Errorf("red = %q", got)
	}
	if st.red("") != "" {
		t.Error("empty text must stay empty")
	}
}

func TestColumnsAlignColouredCells(t *testing.T) {
	t.Parallel()
	st := Style{Color: true}
	rows := columns([][]string{
		{"NAME", "STATE", "PORTS"},
		{"redis", st.red("restarting"), "-"},
		{"postgres-long", st.green("running"), "5432→5432/tcp"},
	}, "  ")
	var plain []string
	for _, r := range rows {
		if visibleWidth(r) != len([]rune(stripANSI(r))) {
			t.Errorf("visibleWidth mismatch for %q", r)
		}
		plain = append(plain, stripANSI(r))
	}
	want := "" +
		"  NAME           STATE       PORTS\n" +
		"  redis          restarting  -\n" +
		"  postgres-long  running     5432→5432/tcp"
	if got := strings.Join(plain, "\n"); got != want {
		t.Errorf("columns:\n%s\nwant:\n%s", got, want)
	}
}

func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b {
			for i < len(s) && s[i] != 'm' {
				i++
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func TestNotCheckedGroupsIdenticalGaps(t *testing.T) {
	t.Parallel()
	r := model.Report{}
	for range 40 {
		r.Gaps = append(r.Gaps, model.CapabilityGap{Target: "prod", Provider: "docker", Check: "container.logs", Reason: "permission denied"})
	}
	r.Gaps = append(r.Gaps,
		model.CapabilityGap{Target: "prod", Provider: "graph", Check: "dependency", Reason: `prod/container/api: depends_on "db" not found`},
		model.CapabilityGap{Target: "dev", Provider: "docker", Check: "container.events", Reason: "event stream unavailable"},
	)
	var buf bytes.Buffer
	p := &printer{w: &buf}
	notChecked(p, r, Style{})
	want := `
Not checked (42 gaps)
  Findings can be missing where StackDoctor could not look.
  ! dev/docker container.events: event stream unavailable
  ! prod/docker container.logs: permission denied (×40)
  ! prod/graph dependency: prod/container/api: depends_on "db" not found
`
	if buf.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", buf.String(), want)
	}

	buf.Reset()
	notChecked(p, model.Report{}, Style{})
	if buf.Len() != 0 {
		t.Error("no gaps → no section")
	}
}
