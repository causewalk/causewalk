package linux

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/stackdoctor/stackdoctor/internal/diagnostics"
	"github.com/stackdoctor/stackdoctor/internal/model"
)

// Detectors returns the linux provider's detectors. Host facts are numbers
// with thresholds, which the YAML rule format does not express.
func Detectors() []diagnostics.Detector {
	return []diagnostics.Detector{
		DiskFull{}, InodesFull{}, MemoryPressure{}, CPUSaturation{},
		UnitFailed{}, KernelOOMKill{}, FilesystemError{},
	}
}

const source = "builtin:go/internal/providers/linux/detectors.go"

func finding(info diagnostics.DetectorInfo, sev model.Severity, conf model.Confidence, svc model.ServiceID, title string, ev []model.Evidence, rec, verify []model.Step) model.Finding {
	if title == "" {
		title = info.Name
	}
	return model.Finding{
		ID: model.FindingID(info.ID, []model.ServiceID{svc}), RuleID: info.ID, Title: title,
		Severity: sev, Confidence: conf, Role: info.Role, Services: []model.ServiceID{svc},
		Evidence: ev, Recommendation: rec, Verification: verify,
	}
}

func worse(a, b model.Severity) model.Severity {
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}

func hosts(s *diagnostics.Snapshot) []model.ServiceID {
	ids := make([]model.ServiceID, 0, len(s.Host))
	for id := range s.Host {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// humanBytes formats a size the way df -h would.
func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit && exp < 4; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}

// ---------------------------------------------------------------------------

// DiskFull reports filesystems that are (almost) out of space.
type DiskFull struct{}

// Info implements diagnostics.Detector.
func (DiskFull) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "linux.disk-full", Name: "Filesystem almost full",
		Description: "A filesystem is at least 90% full (df Use%). At 100% writes fail: databases stop, " +
			"logs are lost, containers cannot start. ≥ 90% warning, ≥ 95% error, ≥ 99% or under 256 MiB free critical.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleCause,
		Tags: []string{"linux", "disk", "capacity"}, Source: source,
	}
}

func diskSeverity(f model.Filesystem) model.Severity {
	switch {
	case f.UsePercent >= 99 || (f.AvailBytes < 256<<20 && f.SizeBytes >= 4<<30):
		return model.SeverityCritical
	case f.UsePercent >= 95:
		return model.SeverityError
	case f.UsePercent >= 90:
		return model.SeverityWarning
	}
	return ""
}

// Detect implements diagnostics.Detector.
func (d DiskFull) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range hosts(s) {
		h := s.Host[id]
		var sev model.Severity
		var ev []model.Evidence
		var mounts []string
		for _, f := range h.Data.Filesystems {
			fs := diskSeverity(f)
			if fs == "" {
				continue
			}
			sev = worse(sev, fs)
			mounts = append(mounts, f.Mount)
			ev = append(ev, model.Evidence{Service: id, Source: "metrics", At: h.At, Text: fmt.Sprintf(
				"%s (%s on %s) is %.0f%% full: %s free of %s", f.Mount, f.Type, f.Device, f.UsePercent, humanBytes(f.AvailBytes), humanBytes(f.SizeBytes))})
		}
		if sev == "" {
			continue
		}
		m := mounts[0]
		out = append(out, finding(info, sev, info.Confidence, id, fmt.Sprintf("Filesystem almost full: %s", strings.Join(mounts, ", ")), ev,
			[]model.Step{
				{Text: "Find what grew. These commands only read (run manually):", Command: "sudo du -xh --max-depth=2 " + m + " 2>/dev/null | sort -h | tail -20"},
				{Text: "On Docker hosts, check images, build cache, volumes and container logs.", Command: "docker system df -v"},
				{Text: "Free space only after you have verified the data is not needed and has a backup; prefer rotating logs and removing unused images over deleting data files. StackDoctor deletes nothing."},
			},
			[]model.Step{{Text: "Usage is back under 90%.", Command: "df -h " + m}},
		))
	}
	return out
}

// ---------------------------------------------------------------------------

// InodesFull reports filesystems that are running out of inodes.
type InodesFull struct{}

// Info implements diagnostics.Detector.
func (InodesFull) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "linux.inode-exhaustion", Name: "Filesystem running out of inodes",
		Description: "A filesystem has used at least 90% of its inodes. When none are left, creating files fails " +
			"with \"No space left on device\" although df shows free space; usually millions of small files " +
			"(sessions, caches, mail queues). ≥ 90% warning, ≥ 95% error, ≥ 99% critical.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleCause,
		Tags: []string{"linux", "disk", "inodes"}, Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d InodesFull) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range hosts(s) {
		h := s.Host[id]
		var sev model.Severity
		var ev []model.Evidence
		var mounts []string
		for _, f := range h.Data.Filesystems {
			if f.Inodes == 0 {
				continue
			}
			var fs model.Severity
			switch {
			case f.InodeUsePct >= 99:
				fs = model.SeverityCritical
			case f.InodeUsePct >= 95:
				fs = model.SeverityError
			case f.InodeUsePct >= 90:
				fs = model.SeverityWarning
			default:
				continue
			}
			sev = worse(sev, fs)
			mounts = append(mounts, f.Mount)
			ev = append(ev, model.Evidence{Service: id, Source: "metrics", At: h.At, Text: fmt.Sprintf(
				"%s has used %.0f%% of its inodes: %d free of %d (space used: %.0f%%)", f.Mount, f.InodeUsePct, f.InodesFree, f.Inodes, f.UsePercent)})
		}
		if sev == "" {
			continue
		}
		m := mounts[0]
		out = append(out, finding(info, sev, info.Confidence, id, "Filesystem running out of inodes: "+strings.Join(mounts, ", "), ev,
			[]model.Step{
				{Text: "Find directories with the most files (read-only, run manually; may take a while).", Command: "sudo du -x --inodes --max-depth=3 " + m + " 2>/dev/null | sort -n | tail -20"},
				{Text: "Remove files only after verifying they are disposable (old sessions, caches); keep a backup of anything you are unsure about."},
			},
			[]model.Step{{Text: "Inode usage is back under 90%.", Command: "df -i " + m}},
		))
	}
	return out
}

// ---------------------------------------------------------------------------

// MemoryPressure reports a host that is short of memory.
type MemoryPressure struct{}

// Info implements diagnostics.Detector.
func (MemoryPressure) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "linux.memory-pressure", Name: "Host under memory pressure",
		Description: "Available memory is low (MemAvailable under 10% warning, 5% error, 2% critical) or tasks " +
			"stall waiting for memory (PSI memory some ≥ 20% or full ≥ 10% over 60 s). Expect swapping, " +
			"slow responses and the kernel OOM killer. Confidence is high when both signals agree.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleCause,
		Tags: []string{"linux", "memory", "capacity"}, Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d MemoryPressure) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range hosts(s) {
		h := s.Host[id]
		m := h.Data.Memory
		if m == nil || m.TotalBytes == 0 {
			continue
		}
		var sev model.Severity
		signals := 0
		var ev []model.Evidence
		pct := float64(m.AvailableBytes) / float64(m.TotalBytes) * 100
		var availSev model.Severity
		switch {
		case pct < 2:
			availSev = model.SeverityCritical
		case pct < 5:
			availSev = model.SeverityError
		case pct < 10:
			availSev = model.SeverityWarning
		}
		if availSev != "" {
			sev, signals = availSev, 1
			ev = append(ev, model.Evidence{Service: id, Source: "metrics", At: h.At, Text: fmt.Sprintf(
				"available memory %s of %s (%.1f%%)", humanBytes(m.AvailableBytes), humanBytes(m.TotalBytes), pct)})
		}
		if p := h.Data.Pressure; p != nil && p.Memory != nil {
			var psiSev model.Severity
			switch {
			case p.Memory.FullAvg60 >= 10:
				psiSev = model.SeverityError
			case p.Memory.SomeAvg60 >= 20:
				psiSev = model.SeverityWarning
			}
			if psiSev != "" {
				sev = worse(sev, psiSev)
				signals++
				ev = append(ev, model.Evidence{Service: id, Source: "metrics", At: h.At, Text: fmt.Sprintf(
					"tasks stalled on memory %.1f%% of the last 60 s (all tasks: %.1f%%)", p.Memory.SomeAvg60, p.Memory.FullAvg60)})
			}
		}
		if sev == "" {
			continue
		}
		if m.SwapTotalBytes > 0 && m.SwapFreeBytes*10 < m.SwapTotalBytes {
			ev = append(ev, model.Evidence{Service: id, Source: "metrics", At: h.At, Text: fmt.Sprintf(
				"swap almost exhausted: %s free of %s", humanBytes(m.SwapFreeBytes), humanBytes(m.SwapTotalBytes))})
		}
		conf := model.ConfidenceMedium
		if signals >= 2 {
			conf = model.ConfidenceHigh
		}
		out = append(out, finding(info, sev, conf, id, "", ev,
			[]model.Step{
				{Text: "See which processes use the most memory (read-only).", Command: "ps -eo pid,user,rss,comm --sort=-rss | head -15"},
				{Text: "On Docker hosts, compare container usage with their limits.", Command: "docker stats --no-stream"},
				{Text: "Set memory limits on the largest consumers or add memory; restart a leaking service only in your normal maintenance way."},
			},
			[]model.Step{{Text: "Available memory stays above 10% and memory stalls drop to near zero.", Command: "free -h; cat /proc/pressure/memory"}},
		))
	}
	return out
}

// ---------------------------------------------------------------------------

// CPUSaturation reports a host whose CPUs cannot keep up.
type CPUSaturation struct{}

// Info implements diagnostics.Detector.
func (CPUSaturation) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "linux.cpu-saturation", Name: "Host CPU saturated",
		Description: "The 5-minute load is at least twice the number of CPUs and, where pressure stall " +
			"information exists, tasks wait for a CPU at least 40% of the time (80%: error). Load alone also " +
			"counts tasks blocked on disk, so without PSI confidence is low.",
		Severity: model.SeverityWarning, Confidence: model.ConfidenceMedium, Role: model.RoleEither,
		Tags: []string{"linux", "cpu", "capacity"}, Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d CPUSaturation) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range hosts(s) {
		h := s.Host[id]
		l, cpus := h.Data.Load, h.Data.CPUs
		if l == nil || cpus == 0 {
			continue
		}
		ratio := l.Load5 / float64(cpus)
		ev := []model.Evidence{{Service: id, Source: "metrics", At: h.At, Text: fmt.Sprintf(
			"load average %.2f %.2f %.2f on %d CPUs (%.1f per CPU over 5 min)", l.Load1, l.Load5, l.Load15, cpus, ratio)}}
		var sev model.Severity
		conf := info.Confidence
		if p := h.Data.Pressure; p != nil && p.CPU != nil {
			if ratio < 2 && p.CPU.SomeAvg60 < 60 {
				continue
			}
			switch {
			case p.CPU.SomeAvg60 >= 80:
				sev = model.SeverityError
			case p.CPU.SomeAvg60 >= 40:
				sev = model.SeverityWarning
			default:
				continue // high load, but not waiting for CPU: likely I/O
			}
			if ratio >= 2 {
				conf = model.ConfidenceHigh
			}
			ev = append(ev, model.Evidence{Service: id, Source: "metrics", At: h.At, Text: fmt.Sprintf(
				"tasks waited for a CPU %.1f%% of the last 60 s", p.CPU.SomeAvg60)})
		} else {
			if ratio < 2 {
				continue
			}
			sev, conf = model.SeverityWarning, model.ConfidenceLow
		}
		out = append(out, finding(info, sev, conf, id, "", ev,
			[]model.Step{
				{Text: "See which processes use the CPU (read-only).", Command: "top -b -n 1 -o %CPU | head -20"},
				{Text: "On Docker hosts, compare container CPU usage.", Command: "docker stats --no-stream"},
				{Text: "Limit or move the heaviest workload, or add CPUs."},
			},
			[]model.Step{{Text: "Load per CPU stays under 1 and CPU stalls drop.", Command: "cat /proc/loadavg /proc/pressure/cpu"}},
		))
	}
	return out
}

// ---------------------------------------------------------------------------

// UnitFailed reports failed systemd units.
type UnitFailed struct{}

// Info implements diagnostics.Detector.
func (UnitFailed) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "linux.unit-failed", Name: "systemd unit failed",
		Description: "A systemd unit is in the failed state: its process exited with an error, timed out, or " +
			"a condition failed. The unit's recent journal errors are attached when readable.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleEither,
		Tags: []string{"linux", "systemd", "availability"}, Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d UnitFailed) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, hid := range hosts(s) {
		h := s.Host[hid]
		target, _, _, err := hid.Parts()
		if err != nil {
			continue
		}
		for _, u := range h.Data.FailedUnits {
			id := UnitServiceID(target, u.Name)
			text := fmt.Sprintf("unit %s is %s (%s)", u.Name, u.Active, u.Sub)
			if u.Description != "" {
				text += ": " + u.Description
			}
			ev := []model.Evidence{{Service: id, Source: "state", At: h.At, Text: text}}
			if j, ok := s.Journal[hid]; ok {
				var lines []model.Evidence
				for _, e := range j.Data.Entries {
					if e.Unit == u.Name {
						lines = append(lines, model.Evidence{Service: id, Source: "logs", At: e.At, Text: e.Message})
					}
				}
				if len(lines) > 3 {
					lines = lines[len(lines)-3:]
				}
				ev = append(ev, lines...)
			}
			out = append(out, finding(info, info.Severity, info.Confidence, id, "systemd unit failed: "+u.Name, ev,
				[]model.Step{
					{Text: "Read why it failed (read-only).", Command: "systemctl status " + u.Name + " --no-pager"},
					{Text: "Read its recent log.", Command: "journalctl -u " + u.Name + " -n 50 --no-pager"},
					{Text: "Fix the cause, then start it again the usual way (systemctl restart " + u.Name + "); StackDoctor does not restart anything. If the unit is obsolete, disable it deliberately instead."},
				},
				[]model.Step{{Text: u.Name + " is active, or no longer listed as failed.", Command: "systemctl list-units --state=failed"}},
			))
		}
	}
	return out
}

// ---------------------------------------------------------------------------

func journalFinding(info diagnostics.DetectorInfo, s *diagnostics.Snapshot, match *regexp.Regexp, rec, verify []model.Step) []model.Finding {
	var out []model.Finding
	ids := make([]model.ServiceID, 0, len(s.Journal))
	for id := range s.Journal {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		var ev []model.Evidence
		for _, e := range s.Journal[id].Data.Entries {
			if match.MatchString(e.Message) {
				ev = append(ev, model.Evidence{Service: id, Source: "logs", At: e.At, Text: e.Message})
			}
		}
		if len(ev) == 0 {
			continue
		}
		total := len(ev)
		if len(ev) > 5 {
			ev = ev[len(ev)-5:]
		}
		title := info.Name
		if total > 1 {
			title = fmt.Sprintf("%s (%d journal entries)", info.Name, total)
		}
		out = append(out, finding(info, info.Severity, info.Confidence, id, title, ev, rec, verify))
	}
	return out
}

// KernelOOMKill reports processes killed by the kernel OOM killer.
type KernelOOMKill struct{}

// Info implements diagnostics.Detector.
func (KernelOOMKill) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "linux.kernel-oom-kill", Name: "Kernel OOM killer killed a process",
		Description: "The journal shows the kernel's out-of-memory killer ending a process, either because the " +
			"host ran out of memory or a cgroup (container, systemd unit) hit its memory limit.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleCause,
		Tags: []string{"linux", "memory", "oom"}, Source: source,
	}
}

var oomPattern = regexp.MustCompile(`(?i)(Out of memory: Kill(ed)? process|oom-kill:|Memory cgroup out of memory|invoked oom-killer)`)

// Detect implements diagnostics.Detector.
func (d KernelOOMKill) Detect(s *diagnostics.Snapshot) []model.Finding {
	return journalFinding(d.Info(), s, oomPattern,
		[]model.Step{
			{Text: "See what was killed and the memory state at that moment (read-only).", Command: "journalctl -k --since -2h --no-pager | grep -i -A20 oom"},
			{Text: "\"Memory cgroup out of memory\" means a container or unit hit its own limit: raise that limit or fix the leak. Otherwise the host itself ran out: see linux.memory-pressure."},
		},
		[]model.Step{{Text: "No new OOM kills in the journal.", Command: "journalctl -k --since -1h --no-pager | grep -ci 'killed process'"}})
}

// FilesystemError reports kernel filesystem and block-device errors.
type FilesystemError struct{}

// Info implements diagnostics.Detector.
func (FilesystemError) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "linux.filesystem-error", Name: "Filesystem or disk I/O errors",
		Description: "The kernel logged filesystem corruption, block-device I/O errors or a remount read-only. " +
			"Writes may already be failing and data may be at risk.",
		Severity: model.SeverityCritical, Confidence: model.ConfidenceHigh, Role: model.RoleCause,
		Tags: []string{"linux", "disk", "hardware"}, Source: source,
	}
}

var fsErrorPattern = regexp.MustCompile(`(EXT4-fs error|EXT4-fs warning.*(I/O error|errors)|XFS \([^)]*\): (Corruption|metadata I/O error|Filesystem has been shut down)|BTRFS (error|critical)|Buffer I/O error on dev|I/O error, dev [a-z]|blk_update_request: (critical medium|I/O) error|[Rr]emounting filesystem read-only)`)

// Detect implements diagnostics.Detector.
func (d FilesystemError) Detect(s *diagnostics.Snapshot) []model.Finding {
	return journalFinding(d.Info(), s, fsErrorPattern,
		[]model.Step{
			{Text: "Back up important data from the affected filesystem first, while it is still readable."},
			{Text: "Check whether a filesystem is mounted read-only (read-only).", Command: "findmnt -o TARGET,SOURCE,OPTIONS | grep -w ro"},
			{Text: "Check the disk's health (read-only; needs smartmontools).", Command: "sudo smartctl -H /dev/<disk>"},
			{Text: "Repair (fsck/xfs_repair) only on an unmounted filesystem and only after the backup; plan replacement if the disk reports errors."},
		},
		[]model.Step{{Text: "No new filesystem or I/O errors in the kernel log.", Command: "journalctl -k --since -1h -p err --no-pager"}})
}
