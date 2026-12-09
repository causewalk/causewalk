package linux

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

// Parsers are pure: they take command output and return typed values. They
// tolerate the variations of GNU coreutils, util-linux, iproute2 and busybox
// that matter here, and skip lines they do not understand.

func lines(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if l := strings.TrimRight(sc.Text(), "\r"); strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

// parseUname reads `uname -srm`: "Linux 6.8.0-45-generic x86_64".
func parseUname(b []byte) (kernel, arch string, err error) {
	f := strings.Fields(string(b))
	if len(f) < 3 {
		return "", "", fmt.Errorf("unexpected uname output %q", strings.TrimSpace(string(b)))
	}
	return f[0] + " " + f[1], f[len(f)-1], nil
}

// parseOSRelease returns PRETTY_NAME (or NAME VERSION_ID).
func parseOSRelease(b []byte) string {
	kv := map[string]string{}
	for _, l := range lines(b) {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		kv[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	if p := kv["PRETTY_NAME"]; p != "" {
		return p
	}
	return strings.TrimSpace(kv["NAME"] + " " + kv["VERSION_ID"])
}

func parseNproc(b []byte) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n < 1 {
		return 0, fmt.Errorf("unexpected nproc output %q", strings.TrimSpace(string(b)))
	}
	return n, nil
}

// parseUptime reads /proc/uptime: "350735.47 234388.90".
func parseUptime(b []byte) (int64, error) {
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0, fmt.Errorf("empty /proc/uptime")
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0, fmt.Errorf("parse /proc/uptime: %w", err)
	}
	return int64(v), nil
}

// parseLoadavg reads /proc/loadavg: "0.52 0.61 0.70 1/123 4567".
func parseLoadavg(b []byte) (*model.HostLoad, error) {
	f := strings.Fields(string(b))
	if len(f) < 3 {
		return nil, fmt.Errorf("unexpected /proc/loadavg %q", strings.TrimSpace(string(b)))
	}
	var v [3]float64
	for i := range v {
		x, err := strconv.ParseFloat(f[i], 64)
		if err != nil {
			return nil, fmt.Errorf("parse /proc/loadavg: %w", err)
		}
		v[i] = x
	}
	return &model.HostLoad{Load1: v[0], Load5: v[1], Load15: v[2]}, nil
}

// parseMeminfo reads /proc/meminfo (values in kB). Kernels before 3.14 have
// no MemAvailable; it is then estimated as MemFree + Buffers + Cached.
func parseMeminfo(b []byte) (*model.HostMemory, error) {
	kb := map[string]uint64{}
	for _, l := range lines(b) {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		n, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil {
			continue
		}
		kb[k] = n
	}
	total, ok := kb["MemTotal"]
	if !ok || total == 0 {
		return nil, fmt.Errorf("/proc/meminfo has no MemTotal")
	}
	avail, ok := kb["MemAvailable"]
	if !ok {
		avail = kb["MemFree"] + kb["Buffers"] + kb["Cached"]
	}
	return &model.HostMemory{
		TotalBytes: total * 1024, AvailableBytes: avail * 1024,
		SwapTotalBytes: kb["SwapTotal"] * 1024, SwapFreeBytes: kb["SwapFree"] * 1024,
	}, nil
}

// parsePressure reads `grep -H "" /proc/pressure/*`:
// "/proc/pressure/memory:some avg10=0.00 avg60=0.12 avg300=0.05 total=123".
func parsePressure(b []byte) *model.HostPressure {
	var p model.HostPressure
	found := false
	for _, l := range lines(b) {
		file, rest, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		var dst **model.PSI
		switch file[strings.LastIndex(file, "/")+1:] {
		case "cpu":
			dst = &p.CPU
		case "memory":
			dst = &p.Memory
		case "io":
			dst = &p.IO
		default:
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 4 || (f[0] != "some" && f[0] != "full") {
			continue
		}
		var avg [3]float64
		okAll := true
		for i, key := range []string{"avg10=", "avg60=", "avg300="} {
			v, err := strconv.ParseFloat(strings.TrimPrefix(f[i+1], key), 64)
			if err != nil || !strings.HasPrefix(f[i+1], key) {
				okAll = false
				break
			}
			avg[i] = v
		}
		if !okAll {
			continue
		}
		if *dst == nil {
			*dst = &model.PSI{}
		}
		if f[0] == "some" {
			(*dst).SomeAvg10, (*dst).SomeAvg60, (*dst).SomeAvg300 = avg[0], avg[1], avg[2]
		} else {
			(*dst).FullAvg10, (*dst).FullAvg60, (*dst).FullAvg300 = avg[0], avg[1], avg[2]
		}
		found = true
	}
	if !found {
		return nil
	}
	return &p
}

// pseudoFS are filesystem types that are not disks: full is meaningless or normal.
var pseudoFS = map[string]bool{
	"tmpfs": true, "devtmpfs": true, "overlay": true, "squashfs": true, "proc": true, "sysfs": true,
	"cgroup": true, "cgroup2": true, "devpts": true, "mqueue": true, "efivarfs": true, "nsfs": true,
	"tracefs": true, "debugfs": true, "securityfs": true, "pstore": true, "bpf": true, "ramfs": true,
	"autofs": true, "configfs": true, "fusectl": true, "hugetlbfs": true, "binfmt_misc": true,
	"iso9660": true, "udf": true, "shm": true, "none": true, "rpc_pipefs": true, "nfsd": true,
	"fuse.lxcfs": true, "fuse.gvfsd-fuse": true, "fuse.portal": true,
}

func realFS(device, fsType, mount string) bool {
	if pseudoFS[fsType] {
		return false
	}
	if strings.HasPrefix(device, "/dev/loop") || strings.HasPrefix(mount, "/snap/") ||
		strings.HasPrefix(mount, "/proc") || strings.HasPrefix(mount, "/sys") ||
		strings.HasPrefix(mount, "/run/user/") || strings.HasPrefix(mount, "/var/lib/docker/") {
		return false
	}
	return true
}

// parseDf reads `df -PkT`:
// "Filesystem Type 1024-blocks Used Available Capacity Mounted on". The mount
// point is the rest of the line and may contain spaces.
func parseDf(b []byte) []model.Filesystem {
	var out []model.Filesystem
	seen := map[string]bool{}
	for i, l := range lines(b) {
		f := strings.Fields(l)
		if i == 0 && len(f) > 0 && f[0] == "Filesystem" {
			continue
		}
		if len(f) < 7 {
			continue
		}
		size, err1 := strconv.ParseUint(f[2], 10, 64)
		used, err2 := strconv.ParseUint(f[3], 10, 64)
		avail, err3 := strconv.ParseUint(f[4], 10, 64)
		pct, err4 := strconv.ParseFloat(strings.TrimSuffix(f[5], "%"), 64)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			continue
		}
		mount := strings.Join(f[6:], " ")
		if !realFS(f[0], f[1], mount) || seen[mount] || size == 0 {
			continue
		}
		seen[mount] = true
		out = append(out, model.Filesystem{
			Device: f[0], Type: f[1], Mount: mount,
			SizeBytes: size * 1024, UsedBytes: used * 1024, AvailBytes: avail * 1024, UsePercent: pct,
		})
	}
	return out
}

// mergeInodes adds `df -Pi` figures to the filesystems, matched by mount point:
// "Filesystem Inodes IUsed IFree IUse% Mounted on". "-" means not reported.
func mergeInodes(fs []model.Filesystem, b []byte) {
	byMount := map[string]int{}
	for i, f := range fs {
		byMount[f.Mount] = i
	}
	for _, l := range lines(b) {
		f := strings.Fields(l)
		if len(f) < 6 || f[0] == "Filesystem" {
			continue
		}
		i, ok := byMount[strings.Join(f[5:], " ")]
		if !ok {
			continue
		}
		total, err1 := strconv.ParseUint(f[1], 10, 64)
		used, err2 := strconv.ParseUint(f[2], 10, 64)
		free, err3 := strconv.ParseUint(f[3], 10, 64)
		pct, err4 := strconv.ParseFloat(strings.TrimSuffix(f[4], "%"), 64)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || total == 0 {
			continue
		}
		fs[i].Inodes, fs[i].InodesUsed, fs[i].InodesFree, fs[i].InodeUsePct = total, used, free, pct
	}
}

// parseSS reads `ss -Htlnp`:
// `LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=812,fd=3))`.
func parseSS(b []byte) []model.Listener {
	var out []model.Listener
	seen := map[string]bool{}
	for _, l := range lines(b) {
		f := strings.Fields(l)
		if len(f) < 5 || f[0] != "LISTEN" {
			continue
		}
		local := f[3]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(local[i+1:])
		if err != nil {
			continue
		}
		addr := strings.Trim(local[:i], "[]")
		if j := strings.Index(addr, "%"); j >= 0 { // 127.0.0.53%lo
			addr = addr[:j]
		}
		if addr == "*" {
			addr = "0.0.0.0"
		}
		ln := model.Listener{Address: addr, Port: port}
		if len(f) > 5 {
			ln.Process, ln.PID = ssProcess(strings.Join(f[5:], " "))
		}
		key := ln.Address + ":" + strconv.Itoa(ln.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ln)
	}
	return out
}

// ssProcess extracts the first process from `users:(("sshd",pid=812,fd=3),…)`.
func ssProcess(s string) (string, int) {
	i := strings.Index(s, `(("`)
	if i < 0 {
		return "", 0
	}
	rest := s[i+3:]
	name, rest, ok := strings.Cut(rest, `"`)
	if !ok {
		return "", 0
	}
	pid := 0
	if j := strings.Index(rest, "pid="); j >= 0 {
		num := rest[j+4:]
		if k := strings.IndexAny(num, ",)"); k >= 0 {
			num = num[:k]
		}
		pid, _ = strconv.Atoi(num)
	}
	return name, pid
}

// parseUnits reads `systemctl list-units --no-legend --plain`:
// "nginx.service loaded failed failed A high performance web server".
// Older systemd prints a "●" marker in front even with --plain.
func parseUnits(b []byte) []model.SystemdUnit {
	out := []model.SystemdUnit{}
	for _, l := range lines(b) {
		f := strings.Fields(l)
		if len(f) > 0 && (f[0] == "●" || f[0] == "*") {
			f = f[1:]
		}
		if len(f) < 4 || !strings.Contains(f[0], ".") {
			continue
		}
		out = append(out, model.SystemdUnit{Name: f[0], Load: f[1], Active: f[2], Sub: f[3], Description: strings.Join(f[4:], " ")})
	}
	return out
}

// maxMessage caps one journal message.
const maxMessage = 2000

// parseJournal reads `journalctl -o json` (one object per line). MESSAGE is a
// string, or an array of bytes when it is not valid UTF-8.
func parseJournal(b []byte) []model.JournalEntry {
	out := []model.JournalEntry{}
	for _, l := range lines(b) {
		var raw struct {
			Realtime   string          `json:"__REALTIME_TIMESTAMP"`
			Priority   string          `json:"PRIORITY"`
			Unit       string          `json:"_SYSTEMD_UNIT"`
			Identifier string          `json:"SYSLOG_IDENTIFIER"`
			Message    json.RawMessage `json:"MESSAGE"`
		}
		if err := json.Unmarshal([]byte(l), &raw); err != nil {
			continue
		}
		us, err := strconv.ParseInt(raw.Realtime, 10, 64)
		if err != nil {
			continue
		}
		prio, err := strconv.Atoi(raw.Priority)
		if err != nil {
			prio = 3
		}
		msg := journalMessage(raw.Message)
		if len(msg) > maxMessage {
			msg = msg[:maxMessage] + "…"
		}
		out = append(out, model.JournalEntry{
			At: time.UnixMicro(us).UTC(), Priority: prio, Unit: raw.Unit, Identifier: raw.Identifier,
			Message: strings.TrimSpace(msg),
		})
	}
	return out
}

func journalMessage(m json.RawMessage) string {
	var s string
	if json.Unmarshal(m, &s) == nil {
		return s
	}
	var bs []byte
	var ints []int
	if json.Unmarshal(m, &ints) == nil {
		for _, i := range ints {
			if i >= 0 && i < 256 {
				bs = append(bs, byte(i))
			}
		}
		return strings.ToValidUTF8(string(bs), "�")
	}
	return ""
}
