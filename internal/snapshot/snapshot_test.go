package snapshot

import (
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

var t0 = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

type svcData struct {
	name   string
	image  string
	config *model.ContainerConfig
	state  *model.ContainerState
	net    *model.ContainerNetwork
}

func report(t *testing.T, at time.Time, targets []string, svcs []svcData, host *model.HostFacts, findings []model.Finding, edges []model.Edge) model.Report {
	t.Helper()
	r := model.NewReport("test", at)
	r.Targets = targets
	obs := func(kind string, id model.ServiceID, target string, v any) {
		o, err := model.NewObservation(target, "docker", kind, id, at, v)
		if err != nil {
			t.Fatal(err)
		}
		r.Observations = append(r.Observations, o)
	}
	for _, s := range svcs {
		target, name, _ := strings.Cut(s.name, "/")
		id := model.MustServiceID(target, model.KindContainer, name)
		r.Services = append(r.Services, model.Service{ID: id, Target: target, Name: name, Kind: model.KindContainer, Image: s.image, Type: "unknown", TypeSource: model.TypeUnknown})
		if s.config != nil {
			obs(model.ObsContainerConfig, id, target, s.config)
		}
		if s.state != nil {
			obs(model.ObsContainerState, id, target, s.state)
		}
		if s.net != nil {
			obs(model.ObsContainerNetwork, id, target, s.net)
		}
		obs(model.ObsContainerLogs, id, target, model.ContainerLogs{Lines: []model.LogLine{{Text: "hello"}}})
	}
	if host != nil {
		obs(model.ObsHostFacts, "", targets[0], host)
	}
	r.Findings, r.Edges = findings, edges
	return r
}

func id(s string) model.ServiceID {
	target, name, _ := strings.Cut(s, "/")
	return model.MustServiceID(target, model.KindContainer, name)
}

func TestCompare(t *testing.T) {
	t.Parallel()
	before := report(t, t0, []string{"prod", "old"}, []svcData{
		{name: "prod/backend", image: "app:1.4", config: &model.ContainerConfig{
			Image: "app:1.4", ImageID: "sha256:aaaaaaaaaaaaaaaa", Env: map[string]string{"REDIS_TIMEOUT": "5000", "DB_PASSWORD": "****", "OLD": "x"},
			MemoryLimitBytes: 2 << 30, JVM: &model.JVMSettings{MaxHeapBytes: 2 << 30, Source: "env JAVA_OPTS"},
			Mounts: []model.Mount{{Type: "bind", Source: "/srv/app", Destination: "/app"}},
		}, state: &model.ContainerState{Status: "running", Running: true, Health: "healthy", RestartCount: 1,
			Ports: []model.PortMapping{{ContainerPort: 8080, Protocol: "tcp", HostPort: 8080}}},
			net: &model.ContainerNetwork{Networks: []model.NetworkAttachment{{Name: "front"}}}},
		{name: "prod/redis", image: "redis:7.2", config: &model.ContainerConfig{Image: "redis:7.2", ImageID: "sha256:bbbbbbbbbbbbbbbb"},
			state: &model.ContainerState{Status: "running", Running: true}},
		{name: "prod/legacy", image: "legacy:1"},
		{name: "old/thing", image: "x:1"},
	}, &model.HostFacts{Kernel: "Linux 6.8.0-45", Filesystems: []model.Filesystem{{Mount: "/", UsePercent: 70}, {Mount: "/data", UsePercent: 50}},
		FailedUnits: []model.SystemdUnit{}},
		[]model.Finding{{RuleID: "docker.restart-loop", Title: "Restart loop", Severity: model.SeverityError, Services: []model.ServiceID{id("prod/legacy")}}},
		[]model.Edge{{From: id("prod/backend"), To: id("prod/legacy"), Source: model.EdgeFromEnvVar, Confidence: model.ConfidenceMedium}})

	after := report(t, t0.Add(time.Hour), []string{"prod", "new"}, []svcData{
		{name: "prod/backend", image: "app:1.5", config: &model.ContainerConfig{
			Image: "app:1.5", ImageID: "sha256:cccccccccccccccc", Env: map[string]string{"REDIS_TIMEOUT": "1000", "DB_PASSWORD": "****", "NEW": ""},
			MemoryLimitBytes: 2 << 30, JVM: &model.JVMSettings{MaxHeapBytes: 1 << 30, Source: "env JAVA_OPTS"},
			Mounts: []model.Mount{{Type: "bind", Source: "/srv/app", Destination: "/app", ReadOnly: true}},
		}, state: &model.ContainerState{Status: "running", Running: true, Health: "unhealthy", RestartCount: 4,
			Ports: []model.PortMapping{{ContainerPort: 8080, Protocol: "tcp", HostPort: 8081}}},
			net: &model.ContainerNetwork{Networks: []model.NetworkAttachment{{Name: "front"}, {Name: "back"}}}},
		{name: "prod/redis", image: "redis:7.2", config: &model.ContainerConfig{Image: "redis:7.2", ImageID: "sha256:dddddddddddddddd"},
			state: &model.ContainerState{Status: "running", Running: true}},
		{name: "prod/worker", image: "worker:2"},
		{name: "new/thing", image: "x:1"},
	}, &model.HostFacts{Kernel: "Linux 6.8.0-49", Filesystems: []model.Filesystem{{Mount: "/", UsePercent: 72}, {Mount: "/data", UsePercent: 91}},
		FailedUnits: []model.SystemdUnit{{Name: "backup.service"}}},
		[]model.Finding{{RuleID: "docker.health-failing", Title: "Health check failing", Severity: model.SeverityError, Services: []model.ServiceID{id("prod/backend")}},
			{RuleID: "x.y", Title: "On new target", Severity: model.SeverityWarning, Services: []model.ServiceID{id("new/thing")}}},
		nil)

	d := Compare(Side{Name: "before", Report: before}, Side{Name: "after", Report: after})
	if strings.Join(d.TargetsAdded, ",") != "new" || strings.Join(d.TargetsRemoved, ",") != "old" {
		t.Errorf("targets +%v -%v", d.TargetsAdded, d.TargetsRemoved)
	}
	got := map[string]model.ServiceDiff{}
	for _, s := range d.Services {
		got[s.Name] = s
	}
	if len(got) != 4 {
		t.Fatalf("services %+v (services of a target on one side only are not listed)", d.Services)
	}
	if got["worker"].Status != model.DiffAdded || got["legacy"].Status != model.DiffRemoved || got["legacy"].Changes[0].From != "legacy:1" {
		t.Errorf("added/removed %+v %+v", got["worker"], got["legacy"])
	}
	changes := map[string]model.Change{}
	for _, c := range got["backend"].Changes {
		changes[c.Field] = c
	}
	want := map[string]model.Change{
		"image":             {Field: "image", From: "app:1.4", To: "app:1.5"},
		"env.REDIS_TIMEOUT": {Field: "env.REDIS_TIMEOUT", From: "5000", To: "1000"},
		"env.OLD":           {Field: "env.OLD", From: "x", Note: "removed"},
		"env.NEW":           {Field: "env.NEW", To: `""`, Note: "added"},
		"jvm.max_heap":      {Field: "jvm.max_heap", From: "2 GiB", To: "1 GiB", Note: "halved"},
		"mount /app":        {Field: "mount /app", From: "bind /srv/app", To: "bind /srv/app (ro)"},
		"health":            {Field: "health", From: "healthy", To: "unhealthy"},
		"restart_count":     {Field: "restart_count", From: "1", To: "4", Note: "+3 restarts"},
		"network":           {Field: "network", To: "back", Note: "added"},
	}
	for f, w := range want {
		if changes[f] != w {
			t.Errorf("%s: got %+v, want %+v", f, changes[f], w)
		}
	}
	for _, f := range []string{"env.DB_PASSWORD", "memory_limit", "image_id"} {
		if c, ok := changes[f]; ok {
			t.Errorf("unexpected change %+v", c)
		}
	}
	var ports []string
	for _, c := range got["backend"].Changes {
		if c.Field == "port" {
			ports = append(ports, c.From+c.To)
		}
	}
	if strings.Join(ports, " ") != "0.0.0.0:8080→8080/tcp 0.0.0.0:8081→8080/tcp" {
		t.Errorf("ports %v", ports)
	}
	if c := got["redis"].Changes; len(c) != 1 || c[0].Field != "image_id" || c[0].From != "bbbbbbbbbbbb" || !strings.Contains(c[0].Note, "same tag") {
		t.Errorf("redis %+v", c)
	}

	if len(d.Hosts) != 1 {
		t.Fatalf("hosts %+v", d.Hosts)
	}
	var host []string
	for _, c := range d.Hosts[0].Changes {
		host = append(host, c.Field+":"+c.From+">"+c.To)
	}
	if strings.Join(host, " ") != "kernel:Linux 6.8.0-45>Linux 6.8.0-49 disk /data:50%>91% failed_unit:>backup.service" {
		t.Errorf("host changes %v (a 2-point disk change is noise)", host)
	}
	if len(d.FindingsNew) != 1 || d.FindingsNew[0].RuleID != "docker.health-failing" || len(d.FindingsResolved) != 1 {
		t.Errorf("findings new %+v resolved %+v", d.FindingsNew, d.FindingsResolved)
	}
	if len(d.EdgesRemoved) != 1 || len(d.EdgesAdded) != 0 {
		t.Errorf("edges +%v -%v", d.EdgesAdded, d.EdgesRemoved)
	}
	if !strings.Contains(strings.Join(d.Notes, " "), "secret environment values are masked") {
		t.Errorf("notes %v", d.Notes)
	}
	if Empty(d) {
		t.Error("diff is not empty")
	}
	if !Empty(Compare(Side{Name: "a", Report: before}, Side{Name: "b", Report: before})) {
		t.Error("a report compared with itself must have no changes")
	}
}

func TestCompareWithoutConfig(t *testing.T) {
	t.Parallel()
	a := report(t, t0, []string{"p"}, []svcData{{name: "p/x", image: "x:1", config: &model.ContainerConfig{Image: "x:1"}}}, nil, nil, nil)
	b := report(t, t0, []string{"p"}, []svcData{{name: "p/x", image: "x:2"}}, nil, nil, nil)
	d := Compare(Side{Name: "a", Report: a}, Side{Name: "b", Report: b})
	if len(d.Services) != 1 || d.Services[0].Changes[0].Field != "image" {
		t.Errorf("image from the service when config is missing: %+v", d.Services)
	}
	if len(d.Notes) != 1 || !strings.HasPrefix(d.Notes[0], "b has no configuration data") {
		t.Errorf("notes %v", d.Notes)
	}
}

// A target that failed on one side is not compared: its services did not
// disappear, they were not seen.
func TestCompareUnscannedTarget(t *testing.T) {
	t.Parallel()
	a := report(t, t0, []string{"p", "q"}, []svcData{{name: "p/x", image: "x:1"}, {name: "q/y", image: "y:1"}}, nil,
		[]model.Finding{{RuleID: "r", Title: "T", Severity: model.SeverityError, Services: []model.ServiceID{id("p/x")}}}, nil)
	b := report(t, t0, []string{"p", "q"}, []svcData{{name: "q/y", image: "y:2"}}, nil, nil, nil)
	b.Errors = []model.TargetError{{Target: "p", Stage: "connect", Message: "dial tcp: i/o timeout"}}
	d := Compare(Side{Name: "a", Report: a}, Side{Name: "now", Report: b})
	if len(d.Unscanned) != 1 || d.Unscanned[0] != (model.UnscannedTarget{Target: "p", Side: "now", Reason: "connect failed: dial tcp: i/o timeout"}) {
		t.Errorf("unscanned %+v", d.Unscanned)
	}
	if len(d.Services) != 1 || d.Services[0].Name != "y" || len(d.FindingsResolved) != 0 {
		t.Errorf("services %+v, resolved %+v: nothing of p may be reported", d.Services, d.FindingsResolved)
	}
}

func TestStore(t *testing.T) {
	t.Parallel()
	st := Store{Dir: filepath.Join(t.TempDir(), "snapshots")}
	r := report(t, t0, []string{"prod"}, []svcData{{name: "prod/x", image: "x:1"}}, nil, nil, nil)
	sn := New("before", r)
	for _, o := range sn.Report.Observations {
		if o.Kind == model.ObsContainerLogs {
			t.Error("logs must not be kept in snapshots")
		}
	}
	path, err := st.Save(sn, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(st.Dir, "default", "before.json.gz"); path != want {
		t.Errorf("path %s, want %s", path, want)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", info.Mode(), err)
	}
	if _, err := st.Save(sn, false); !errors.Is(err, ErrExists) {
		t.Errorf("second save: %v", err)
	}
	if _, err := st.Save(sn, true); err != nil {
		t.Errorf("forced save: %v", err)
	}

	r.Workspace = "shop"
	if _, err := st.Save(New("before", r), false); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(New("after", r), false); err != nil {
		t.Fatal(err)
	}
	list, err := st.List()
	if err != nil || len(list) != 3 {
		t.Fatalf("list %v, %v", list, err)
	}
	if _, err := st.Find("before"); err == nil || !strings.Contains(err.Error(), "default/before, shop/before") {
		t.Errorf("ambiguous name: %v", err)
	}
	e, err := st.Find("shop/before")
	if err != nil || e.Snapshot.Report.Workspace != "shop" || len(e.Snapshot.Report.Services) != 1 {
		t.Errorf("find qualified: %+v, %v", e, err)
	}
	if e, err := st.Find("after"); err != nil || e.Ref() != "shop/after" {
		t.Errorf("find unique: %v, %v", e.Ref(), err)
	}
	for _, bad := range []string{"../etc/passwd", "shop/../x", "nope"} {
		if _, err := st.Find(bad); err == nil {
			t.Errorf("Find(%q) must fail", bad)
		}
	}
	if _, err := st.Save(New("../escape", r), false); err == nil {
		t.Error("names with a path must be refused")
	}
	if _, err := st.Delete("default/before"); err != nil {
		t.Fatal(err)
	}
	if e, err := st.Find("before"); err != nil || e.Ref() != "shop/before" {
		t.Errorf("after delete: %v, %v", e.Ref(), err)
	}

	// The file is gzip-compressed JSON with a format version.
	f, _ := os.Open(filepath.Join(st.Dir, "shop", "after.json.gz"))
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(zr)
	if !strings.HasPrefix(string(raw), `{"snapshot_version":1,"name":"after"`) {
		t.Errorf("file starts %.60s", raw)
	}
}

func TestDirAndName(t *testing.T) {
	t.Parallel()
	env := func(v string) func(string) string { return func(string) string { return v } }
	if got := Dir(env("/x/data"), "/home/u", "linux"); got != "/x/data/stackdoctor/snapshots" {
		t.Error(got)
	}
	if got := Dir(env("relative"), "/home/u", "linux"); got != "/home/u/.local/share/stackdoctor/snapshots" {
		t.Error(got)
	}
	if got := Dir(env(""), "/Users/u", "darwin"); got != "/Users/u/Library/Application Support/stackdoctor/snapshots" {
		t.Error(got)
	}
	if err := model.ValidateName("snapshot", DefaultName(t0)); err != nil {
		t.Error(err)
	}
}
