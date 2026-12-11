package model

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSeverityOrdering(t *testing.T) {
	t.Parallel()
	if !SeverityCritical.AtLeast(SeverityError) {
		t.Error("critical should be at least error")
	}
	if SeverityWarning.AtLeast(SeverityError) {
		t.Error("warning should not be at least error")
	}
	if Severity("bogus").AtLeast(SeverityInfo) {
		t.Error("invalid severity must never satisfy AtLeast")
	}
}

func TestEnumJSONIsStrict(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		into any
		json string
		ok   bool
	}{
		{"severity ok", new(Severity), `"critical"`, true},
		{"severity bad", new(Severity), `"fatal"`, false},
		{"confidence ok", new(Confidence), `"medium"`, true},
		{"confidence bad", new(Confidence), `"certain"`, false},
		{"kind ok", new(ServiceKind), `"systemd"`, true},
		{"kind bad", new(ServiceKind), `"pod"`, false},
		{"edge source ok", new(EdgeSource), `"env_var"`, true},
		{"edge source bad", new(EdgeSource), `"guess"`, false},
		{"type source ok", new(TypeSource), `"image"`, true},
		{"conn ok", new(ConnectionType), `"docker-context"`, true},
		{"conn bad", new(ConnectionType), `"telnet"`, false},
		{"role ok", new(Role), `"symptom"`, true},
		{"role bad", new(Role), `"maybe"`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := json.Unmarshal([]byte(tt.json), tt.into)
			if (err == nil) != tt.ok {
				t.Fatalf("Unmarshal(%s) err = %v, want ok=%v", tt.json, err, tt.ok)
			}
		})
	}
}

func TestEdgeSourceDefaultConfidence(t *testing.T) {
	t.Parallel()
	want := map[EdgeSource]Confidence{
		EdgeFromUser: ConfidenceHigh, EdgeFromLabel: ConfidenceHigh,
		EdgeFromComposeDependsOn: ConfidenceHigh, EdgeFromNginxUpstream: ConfidenceHigh,
		EdgeFromEnvVar: ConfidenceMedium, EdgeFromTCPObserved: ConfidenceMedium,
		EdgeFromNetwork: ConfidenceLow,
	}
	for _, src := range EdgeSources {
		if got := src.DefaultConfidence(); got != want[src] {
			t.Errorf("%s: got %s, want %s", src, got, want[src])
		}
	}
}

func TestServiceID(t *testing.T) {
	t.Parallel()
	id, err := NewServiceID("prod-app", KindContainer, "kfks-redis-1")
	if err != nil {
		t.Fatal(err)
	}
	if id != "prod-app/container/kfks-redis-1" {
		t.Fatalf("id = %q", id)
	}
	target, kind, name, err := id.Parts()
	if err != nil || target != "prod-app" || kind != KindContainer || name != "kfks-redis-1" {
		t.Fatalf("Parts() = %q %q %q %v", target, kind, name, err)
	}

	bad := []struct {
		target string
		kind   ServiceKind
		name   string
	}{
		{"", KindContainer, "x"},
		{"a/b", KindContainer, "x"},
		{"t", "pod", "x"},
		{"t", KindContainer, "x;rm -rf /"},
		{"t", KindContainer, "-leading-dash"},
	}
	for _, b := range bad {
		if _, err := NewServiceID(b.target, b.kind, b.name); err == nil {
			t.Errorf("NewServiceID(%q, %q, %q) should fail", b.target, b.kind, b.name)
		}
	}
	for _, s := range []ServiceID{"a/container", "a/pod/x", "a/container/x/y"} {
		if err := s.Validate(); err == nil {
			t.Errorf("Validate(%q) should fail", s)
		}
	}
}

func TestFindingIDDeterministic(t *testing.T) {
	t.Parallel()
	a := MustServiceID("t", KindContainer, "a")
	b := MustServiceID("t", KindContainer, "b")
	id1 := FindingID("redis.aof-corruption", []ServiceID{a, b})
	id2 := FindingID("redis.aof-corruption", []ServiceID{b, a, a})
	if id1 != id2 {
		t.Errorf("order/duplicates changed the id: %s vs %s", id1, id2)
	}
	if !strings.HasPrefix(id1, "f_") || len(id1) != 14 {
		t.Errorf("unexpected id format %q", id1)
	}
	if FindingID("docker.restart-loop", []ServiceID{a, b}) == id1 {
		t.Error("different rules must give different ids")
	}
	if FindingID("redis.aof-corruption", []ServiceID{a}) == id1 {
		t.Error("different services must give different ids")
	}
}

func TestDuration(t *testing.T) {
	t.Parallel()
	var s Settings
	if err := json.Unmarshal([]byte(`{"timeout":"1m30s","concurrency":2}`), &s); err != nil {
		t.Fatal(err)
	}
	if s.Timeout.Std() != 90*time.Second {
		t.Fatalf("timeout = %v", s.Timeout)
	}
	out, err := json.Marshal(DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"read_only":true,"redact_secrets":true,"timeout":"10s","concurrency":4}`; string(out) != want {
		t.Errorf("DefaultSettings JSON = %s, want %s", out, want)
	}
	for _, bad := range []string{`"ten seconds"`, `"-5s"`, `10`} {
		var d Duration
		if err := json.Unmarshal([]byte(bad), &d); err == nil {
			t.Errorf("Duration %s should fail", bad)
		}
	}
}

func TestTargetValidate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		t    Target
		ok   bool
	}{
		{"local", Target{Name: "localhost", Connection: ConnectionSpec{Type: ConnLocal}}, true},
		{"ssh alias", Target{Name: "kfks-test", Connection: ConnectionSpec{Type: ConnSSH, Host: "kfks-test"}}, true},
		{"ssh no host", Target{Name: "x", Connection: ConnectionSpec{Type: ConnSSH}}, false},
		{"ctx no name", Target{Name: "x", Connection: ConnectionSpec{Type: ConnDockerContext}}, false},
		{"bad type", Target{Name: "x", Connection: ConnectionSpec{Type: "telnet"}}, false},
		{"bad name", Target{Name: "has space", Connection: ConnectionSpec{Type: ConnLocal}}, false},
		{"postgres ok", pgTarget(PostgresAccess{Service: "*", User: "causewalk", Password: "keyring://pg", SSLMode: "require"}), true},
		{"postgres no password", pgTarget(PostgresAccess{Service: "db", User: "monitor"}), true},
		{"postgres plain password", pgTarget(PostgresAccess{Service: "db", User: "u", Password: "hunter2"}), false},
		{"postgres bad secret name", pgTarget(PostgresAccess{Service: "db", User: "u", Password: "keyring://a b"}), false},
		{"postgres no service", pgTarget(PostgresAccess{User: "u"}), false},
		{"postgres injected user", pgTarget(PostgresAccess{Service: "db", User: "u password=x"}), false},
		{"postgres injected database", pgTarget(PostgresAccess{Service: "db", User: "u", Database: "d host=evil"}), false},
		{"postgres verify-full unsupported", pgTarget(PostgresAccess{Service: "db", User: "u", SSLMode: "verify-full"}), false},
		{"postgres duplicate", pgTarget(PostgresAccess{Service: "db", User: "u"}, PostgresAccess{Service: "db", User: "v"}), false},
		{"redis ok", redisTarget(RedisAccess{Service: "*", User: "monitor", Password: "keyring://r"}), true},
		{"redis no password", redisTarget(RedisAccess{Service: "cache"}), true},
		{"redis user without password", redisTarget(RedisAccess{Service: "cache", User: "monitor"}), false},
		{"redis plain password", redisTarget(RedisAccess{Service: "cache", Password: "hunter2"}), false},
		{"redis duplicate", redisTarget(RedisAccess{Service: "cache"}, RedisAccess{Service: "cache"}), false},
		{"service postgres", svcTarget(ServiceSpec{Name: "db", Type: "postgres", Address: "127.0.0.1:5432"}), true},
		{"service ipv6", svcTarget(ServiceSpec{Name: "db", Type: "redis", Address: "[::1]:6379"}), true},
		{"service http", svcTarget(ServiceSpec{Name: "api", Type: "http", URL: "https://api.internal/health", ExpectStatus: []int{200, 401}, TLSSkipVerify: true}), true},
		{"service no port", svcTarget(ServiceSpec{Name: "db", Type: "postgres", Address: "127.0.0.1"}), false},
		{"service bad port", svcTarget(ServiceSpec{Name: "db", Type: "postgres", Address: "h:99999"}), false},
		{"service url on tcp", svcTarget(ServiceSpec{Name: "db", Type: "redis", Address: "h:1", URL: "http://h/"}), false},
		{"service address on http", svcTarget(ServiceSpec{Name: "api", Type: "http", Address: "h:80", URL: "http://h/"}), false},
		{"service url credentials", svcTarget(ServiceSpec{Name: "api", Type: "http", URL: "http://u:p@h/"}), false},
		{"service url scheme", svcTarget(ServiceSpec{Name: "api", Type: "http", URL: "file:///etc/passwd"}), false},
		{"service bad status", svcTarget(ServiceSpec{Name: "api", Type: "http", URL: "http://h/", ExpectStatus: []int{42}}), false},
		{"service bad type", svcTarget(ServiceSpec{Name: "x", Type: "mysql", Address: "h:3306"}), false},
		{"service duplicate", svcTarget(ServiceSpec{Name: "a", Type: "redis", Address: "h:1"}, ServiceSpec{Name: "a", Type: "redis", Address: "h:2"}), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if err := tt.t.Validate(); (err == nil) != tt.ok {
				t.Errorf("Validate() = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}

func svcTarget(s ...ServiceSpec) Target {
	return Target{Name: "srv", Connection: ConnectionSpec{Type: ConnLocal}, Services: s}
}

func redisTarget(a ...RedisAccess) Target {
	return Target{Name: "cache", Connection: ConnectionSpec{Type: ConnLocal}, Redis: a}
}

func pgTarget(a ...PostgresAccess) Target {
	return Target{Name: "db", Connection: ConnectionSpec{Type: ConnLocal}, Postgres: a}
}

func TestObservationRoundTrip(t *testing.T) {
	t.Parallel()
	type state struct {
		Status       string `json:"status"`
		RestartCount int    `json:"restart_count"`
	}
	svc := MustServiceID("t", KindContainer, "redis")
	at := time.Date(2026, 12, 9, 10, 0, 0, 0, time.FixedZone("TRT", 3*3600))
	o, err := NewObservation("t", "docker", "container.state", svc, at, state{"restarting", 14})
	if err != nil {
		t.Fatal(err)
	}
	if o.At.Location() != time.UTC {
		t.Errorf("observation time must be UTC, got %v", o.At.Location())
	}
	var got state
	if err := o.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Status != "restarting" || got.RestartCount != 14 {
		t.Errorf("decoded %+v", got)
	}
}
