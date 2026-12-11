// Package kubernetes reads a Kubernetes cluster with the user's kubectl
// (allowlisted `kubectl get` and `kubectl logs`, explicit --context): its
// workloads, their pods and recent events, and logs of a few pods per
// workload (ARCHITECTURE §4, ADR-011).
package kubernetes

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/model"
)

// Name is the provider name.
const Name = "kubernetes"

// Log collection limits.
const (
	podsPerWorkload  = 2
	maxLogContainers = 40
	previousTail     = 200
	maxLineBytes     = 4096
)

// Provider is the kubernetes provider.
type Provider struct {
	now func() time.Time

	mu       sync.Mutex
	clusters map[string]*scan // by target, for one engine run
}

type scan struct {
	cluster cluster
	at      time.Time
}

var (
	_ discovery.Provider   = (*Provider)(nil)
	_ discovery.Discoverer = (*Provider)(nil)
	_ discovery.Collector  = (*Provider)(nil)
)

// New returns a kubernetes provider.
func New(now func() time.Time) *Provider {
	if now == nil {
		now = time.Now
	}
	return &Provider{now: now, clusters: map[string]*scan{}}
}

// Name implements discovery.Provider.
func (p *Provider) Name() string { return Name }

func gap(t model.Target, check, reason string) model.CapabilityGap {
	return model.CapabilityGap{Target: t.Name, Provider: Name, Check: check, Reason: reason}
}

// Applies implements discovery.Provider: only targets with a kubernetes entry.
func (p *Provider) Applies(_ context.Context, t model.Target, _ connection.Conn) (bool, []model.CapabilityGap, error) {
	return t.Kubernetes != nil, nil, nil
}

// Discover runs `kubectl get` (once for all namespaces, or once per
// configured namespace) and returns the workloads. A cluster Causewalk
// cannot read at all is an error; a forbidden namespace or resource is a gap.
func (p *Provider) Discover(ctx context.Context, t model.Target, c connection.Conn) ([]model.Service, []model.CapabilityGap, error) {
	k := t.Kubernetes
	if k == nil {
		return nil, nil, nil
	}
	var (
		cl   cluster
		gaps []model.CapabilityGap
		read int
	)
	get := func(id connection.CommandID, args ...string) error {
		res, err := c.Run(ctx, id, args...)
		if errors.Is(err, connection.ErrCommandNotFound) {
			return errors.New("kubectl not found where this target runs commands: install kubectl there, or scan the cluster from a machine that has it")
		}
		if err != nil {
			return fmt.Errorf("kubectl get: %w", err)
		}
		scope := "all namespaces"
		if len(args) > 1 {
			scope = "namespace " + args[1]
		}
		if res.Truncated {
			gaps = append(gaps, gap(t, "kubectl-get", fmt.Sprintf("the cluster's objects in %s exceed 32 MiB of JSON and were not read; list fewer namespaces under kubernetes.namespaces", scope)))
			return nil
		}
		stderr := strings.TrimSpace(string(res.Stderr))
		if len(bytes.TrimSpace(res.Stdout)) == 0 {
			if res.ExitCode == 0 {
				return nil
			}
			reason := explain(k.Context, stderr)
			if forbidden(stderr) {
				gaps = append(gaps, gap(t, "kubectl-get", scope+": "+reason))
				return nil
			}
			return errors.New(reason)
		}
		if err := cl.parseList(res.Stdout); err != nil {
			return err
		}
		read++
		// Partial output: some resource kinds were forbidden (RBAC).
		for line := range strings.SplitSeq(stderr, "\n") {
			if forbidden(line) {
				gaps = append(gaps, gap(t, "kubectl-get", scope+": "+explain(k.Context, line)))
			}
		}
		return nil
	}
	if len(k.Namespaces) == 0 {
		if err := get(connection.CmdKubeGet, k.Context); err != nil {
			return nil, gaps, err
		}
	} else {
		for _, ns := range k.Namespaces {
			if err := get(connection.CmdKubeGetNamespace, k.Context, ns); err != nil {
				return nil, gaps, err
			}
		}
	}
	if read == 0 && len(gaps) > 0 {
		return nil, gaps, nil
	}
	p.mu.Lock()
	p.clusters[t.Name] = &scan{cluster: cl, at: p.now()}
	p.mu.Unlock()
	ws, skipped := build(t.Name, k.Context, cl, p.now(), time.Hour)
	if skipped > 0 {
		gaps = append(gaps, gap(t, "workloads", fmt.Sprintf("%d workloads have a namespace plus name longer than 128 characters and are not checked", skipped)))
	}
	svcs := make([]model.Service, 0, len(ws))
	for _, w := range ws {
		svcs = append(svcs, w.service(t.Name))
	}
	return svcs, gaps, nil
}

func forbidden(s string) bool {
	return strings.Contains(s, "Forbidden") || strings.Contains(s, "forbidden")
}

// explain turns kubectl's error output into an actionable reason.
func explain(ctx, stderr string) string {
	first := stderr
	if i := strings.IndexByte(first, '\n'); i >= 0 {
		first = first[:i]
	}
	first = strings.TrimPrefix(first, "error: ")
	first = clip(first)
	switch {
	case strings.Contains(stderr, "context was not found") || strings.Contains(stderr, "does not exist"):
		return fmt.Sprintf("kube context %q not found in the kubeconfig (see `kubectl config get-contexts`): %s", ctx, first)
	case forbidden(stderr):
		return "not allowed by RBAC; Causewalk needs get/list on pods, pods/log, deployments, statefulsets, daemonsets, jobs, services and events: " + first
	case strings.Contains(stderr, "Unauthorized") || strings.Contains(stderr, "credentials") || strings.Contains(stderr, "exec plugin") || strings.Contains(stderr, "getting credentials"):
		return fmt.Sprintf("kubectl could not authenticate to context %q; check that `kubectl --context=%s get pods` works in your shell: %s", ctx, ctx, first)
	case strings.Contains(stderr, "Unable to connect") || strings.Contains(stderr, "connection refused") || strings.Contains(stderr, "timeout") || strings.Contains(stderr, "no such host"):
		return fmt.Sprintf("cannot reach the API server of context %q: %s", ctx, first)
	case first == "":
		return "kubectl get failed without a message"
	}
	return "kubectl get failed: " + first
}

// Collect returns a k8s.workload observation per workload and the logs of
// up to two pods per workload (problem pods first).
func (p *Provider) Collect(ctx context.Context, t model.Target, c connection.Conn, svcs []model.Service, opt discovery.CollectOptions) ([]model.Observation, []model.CapabilityGap, error) {
	k := t.Kubernetes
	p.mu.Lock()
	sc := p.clusters[t.Name]
	delete(p.clusters, t.Name)
	p.mu.Unlock()
	if k == nil || sc == nil {
		return nil, nil, nil
	}
	window := opt.Window
	if window <= 0 {
		window = 30 * time.Minute
	}
	ws, _ := build(t.Name, k.Context, sc.cluster, sc.at, window)
	known := map[model.ServiceID]bool{}
	for _, s := range svcs {
		known[s.ID] = true
	}
	var (
		obs  []model.Observation
		gaps []model.CapabilityGap
	)
	for _, w := range ws {
		if !known[w.id] {
			continue
		}
		o, err := model.NewObservation(t.Name, Name, model.ObsK8sWorkload, w.id, sc.at, w.data)
		if err != nil {
			return nil, nil, err
		}
		obs = append(obs, o)
	}
	if opt.LogTail <= 0 {
		return obs, gaps, nil
	}
	logs, lgaps := p.logs(ctx, t, c, ws, known, sc.at, window, opt)
	return append(obs, logs...), append(gaps, lgaps...), nil
}

type logJob struct {
	w         *workload
	pod       string
	container string
	previous  bool
}

// logs fetches the selected containers' logs with bounded concurrency.
func (p *Provider) logs(ctx context.Context, t model.Target, c connection.Conn, ws []*workload, known map[model.ServiceID]bool, at time.Time, window time.Duration, opt discovery.CollectOptions) ([]model.Observation, []model.CapabilityGap) {
	var jobs []logJob
	containers, wanted := 0, 0
	for _, w := range ws {
		if !known[w.id] {
			continue
		}
		for _, pd := range pickPods(w.data.Pods) {
			for _, ct := range pd.Containers {
				live := ct.State != "waiting" || ct.RestartCount > 0
				prev := ct.RestartCount > 0 && ct.LastTerminated != nil
				if (!live && !prev) || (ct.Init && ct.State == "terminated" && ct.ExitCode != nil && *ct.ExitCode == 0) {
					continue
				}
				wanted++
				if containers >= maxLogContainers {
					continue
				}
				containers++
				if live && ct.State != "waiting" {
					jobs = append(jobs, logJob{w: w, pod: pd.Name, container: ct.Name})
				}
				if prev {
					jobs = append(jobs, logJob{w: w, pod: pd.Name, container: ct.Name, previous: true})
				}
			}
		}
	}
	var gaps []model.CapabilityGap
	if wanted > containers {
		gaps = append(gaps, gap(t, "logs", fmt.Sprintf("logs read for %d of %d selected containers (limit %d per scan); log-based findings may be missing for the rest", containers, wanted, maxLogContainers)))
	}

	type result struct {
		lines     []model.LogLine
		truncated bool
		err       string
	}
	results := make([]result, len(jobs))
	sem := make(chan struct{}, max(1, opt.Concurrency))
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			var (
				res connection.Result
				err error
			)
			ns := j.w.data.Namespace
			if j.previous {
				res, err = c.Run(ctx, connection.CmdKubeLogsPrevious, t.Kubernetes.Context, ns, j.pod, j.container, strconv.Itoa(min(opt.LogTail, previousTail)))
			} else {
				res, err = c.Run(ctx, connection.CmdKubeLogs, t.Kubernetes.Context, ns, j.pod, j.container, strconv.Itoa(int(window.Seconds())), strconv.Itoa(opt.LogTail))
			}
			switch {
			case err != nil:
				results[i].err = err.Error()
			case res.ExitCode != 0:
				results[i].err = explainLogs(string(res.Stderr))
			default:
				results[i].lines, results[i].truncated = parseLogs(res.Stdout), res.Truncated
			}
		})
	}
	wg.Wait()

	byWorkload := map[model.ServiceID]*model.ContainerLogs{}
	var order []model.ServiceID
	failed := map[string]int{}
	for i, j := range jobs {
		r := results[i]
		if r.err != "" {
			failed[r.err]++
			continue
		}
		l, ok := byWorkload[j.w.id]
		if !ok {
			l = &model.ContainerLogs{Since: at.Add(-window), Tail: opt.LogTail, Lines: []model.LogLine{}}
			byWorkload[j.w.id] = l
			order = append(order, j.w.id)
		}
		l.Lines = append(l.Lines, r.lines...)
		l.Truncated = l.Truncated || r.truncated || (!j.previous && len(r.lines) >= opt.LogTail)
	}
	for reason, n := range failed {
		gaps = append(gaps, gap(t, "logs", fmt.Sprintf("%d log reads failed: %s", n, reason)))
	}
	sort.Slice(gaps, func(i, j int) bool { return gaps[i].Reason < gaps[j].Reason })
	var obs []model.Observation
	for _, id := range order {
		l := byWorkload[id]
		sort.SliceStable(l.Lines, func(i, j int) bool { return l.Lines[i].At.Before(l.Lines[j].At) })
		o, err := model.NewObservation(t.Name, Name, model.ObsContainerLogs, id, at, *l)
		if err == nil {
			obs = append(obs, o)
		}
	}
	return obs, gaps
}

func explainLogs(stderr string) string {
	switch {
	case forbidden(stderr):
		return "not allowed by RBAC (Causewalk needs get on pods/log)"
	case strings.Contains(stderr, "previous terminated container") && strings.Contains(stderr, "not found"):
		return "the previous container instance's logs are gone (the node removed them)"
	}
	s := strings.TrimSpace(stderr)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return clip(strings.TrimPrefix(s, "error: "))
}

// pickPods chooses up to podsPerWorkload pods, problem pods first.
func pickPods(pods []model.K8sPod) []model.K8sPod {
	score := func(p model.K8sPod) int {
		s := 0
		if !p.Ready {
			s += 4
		}
		for _, c := range p.Containers {
			if c.RestartCount > 0 {
				s += 2
			}
			if c.State != "running" {
				s++
			}
		}
		return s
	}
	ps := append([]model.K8sPod(nil), pods...)
	sort.SliceStable(ps, func(i, j int) bool {
		if si, sj := score(ps[i]), score(ps[j]); si != sj {
			return si > sj
		}
		return ps[i].Name < ps[j].Name
	})
	return ps[:min(len(ps), podsPerWorkload)]
}

// parseLogs reads `kubectl logs --timestamps` output: "RFC3339Nano text".
func parseLogs(b []byte) []model.LogLine {
	var out []model.LogLine
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		l := model.LogLine{Stream: "stdout", Text: line}
		if ts, rest, ok := strings.Cut(line, " "); ok {
			if at, err := time.Parse(time.RFC3339Nano, ts); err == nil {
				l.At, l.Text = at.UTC(), rest
			}
		}
		if len(l.Text) > maxLineBytes {
			cut := maxLineBytes
			for cut > 0 && (l.Text[cut]&0xC0) == 0x80 {
				cut--
			}
			l.Text = l.Text[:cut]
		}
		out = append(out, l)
	}
	return out
}
