package main

import (
	"bufio"
	"strings"
	"testing"

	"github.com/causewalk/causewalk/pkg/sdk"
)

func TestParseStatsAndCheck(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		stats string
		rules []string
	}{
		{"at the limit", "STAT curr_connections 4\r\nSTAT max_connections 4\r\nSTAT listen_disabled_num 3\r\nEND\r\n", []string{"memcached.connection-limit"}},
		{"near the limit", "STAT curr_connections 95\r\nSTAT max_connections 100\r\nEND\r\n", []string{"memcached.connections-near-limit"}},
		{"evicting when full", "STAT curr_connections 2\r\nSTAT max_connections 1024\r\nSTAT evictions 512\r\nSTAT bytes 63000000\r\nSTAT limit_maxbytes 67108864\r\nEND\r\n", []string{"memcached.evictions"}},
		{"healthy", "STAT curr_connections 10\r\nSTAT max_connections 1024\r\nSTAT evictions 3\r\nSTAT bytes 1000\r\nSTAT limit_maxbytes 67108864\r\nEND\r\n", nil},
	}
	for _, tt := range tests {
		st, err := parseStats(bufio.NewReader(strings.NewReader(tt.stats)))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		var got []string
		for _, f := range check(st) {
			got = append(got, f.RuleID)
			if len(f.Evidence) == 0 || f.Role == "" {
				t.Errorf("%s: incomplete finding %+v", tt.name, f)
			}
		}
		if strings.Join(got, ",") != strings.Join(tt.rules, ",") {
			t.Errorf("%s: rules %v, want %v", tt.name, got, tt.rules)
		}
	}
	if _, err := parseStats(bufio.NewReader(strings.NewReader("ERROR\r\n"))); err == nil {
		t.Error("an ERROR reply must fail")
	}
}

func TestIsMemcached(t *testing.T) {
	t.Parallel()
	for img, want := range map[string]bool{
		"memcached:1.6-alpine": true, "docker.io/library/memcached": true, "bitnami/memcached:1.6@sha256:ab": true,
		"redis:7": false, "acme/memcached-exporter:1": false,
	} {
		if got := isMemcached(sdk.Service{Kind: "container", Image: img}); got != want {
			t.Errorf("%s: %v", img, got)
		}
	}
}
