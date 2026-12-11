package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/causewalk/causewalk/internal/model"
)

// VerifyOptions bound a Verify run.
type VerifyOptions struct {
	// Timeout is how long to wait for services to settle and findings to clear.
	Timeout time.Duration
	// Interval is the pause between rounds.
	Interval time.Duration
	// FailOn is the lowest severity that fails verification.
	FailOn model.Severity
	// Wait pauses between rounds and Clock measures the timeout; nil uses a
	// timer and time.Now. Tests pass fakes (the report clock may be fixed).
	Wait  func(ctx context.Context, d time.Duration) error
	Clock func() time.Time
	// OnRound is called after each round (progress output); may be nil.
	OnRound func(VerifyRound)
}

// VerifyRound is the state after one round.
type VerifyRound struct {
	N int
	// Elapsed is the time since Verify started.
	Elapsed time.Duration
	// Pending lists services that have not settled yet, e.g.
	// "kfks-backend-1: health check starting".
	Pending []string
	// Failing are the findings at or above FailOn.
	Failing []model.Finding
	// Unreachable is true when no target could be connected to.
	Unreachable bool
}

// Passed reports whether the round meets the gate.
func (r VerifyRound) Passed() bool {
	return len(r.Pending) == 0 && len(r.Failing) == 0 && !r.Unreachable
}

// VerifyResult is the outcome of Verify: the last report and round.
type VerifyResult struct {
	Report model.Report
	Last   VerifyRound
	Passed bool
	// TimedOut is true when the timeout ended the run before it passed.
	TimedOut bool
}

// Verify diagnoses repeatedly until every service has settled and no finding
// is at or above opt.FailOn, or until opt.Timeout. It is the post-deploy
// gate: a deploy that is still starting gets time, one that stays broken
// fails with the evidence. Only reads, like Diagnose.
func (e *Engine) Verify(ctx context.Context, req ScanRequest, opt VerifyOptions) (VerifyResult, error) {
	if opt.Timeout <= 0 || opt.Interval <= 0 {
		return VerifyResult{}, errors.New("verify: timeout and interval must be positive")
	}
	wait := opt.Wait
	if wait == nil {
		wait = sleep
	}
	clock := opt.Clock
	if clock == nil {
		clock = time.Now
	}
	start := clock()
	deadline := start.Add(opt.Timeout)
	var res VerifyResult
	for n := 1; ; n++ {
		r, err := e.Diagnose(ctx, req)
		if err != nil {
			return res, err
		}
		round := VerifyRound{
			N: n, Elapsed: clock().Sub(start), Pending: Pending(r),
			Failing: failing(r.Findings, opt.FailOn), Unreachable: UnreachableEverywhere(r),
		}
		res.Report, res.Last = r, round
		if opt.OnRound != nil {
			opt.OnRound(round)
		}
		if round.Passed() {
			res.Passed = true
			return res, nil
		}
		left := deadline.Sub(clock())
		if left <= 0 {
			res.TimedOut = true
			return res, nil
		}
		if err := wait(ctx, min(opt.Interval, left)); err != nil {
			return res, fmt.Errorf("verify: %w", err)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func failing(fs []model.Finding, min model.Severity) []model.Finding {
	var out []model.Finding
	for _, f := range fs {
		if f.Severity.AtLeast(min) {
			out = append(out, f)
		}
	}
	return out
}

// Pending lists services that are still changing state: containers being
// created or restarting, and health checks still in their start period.
// Failed states (exited with an error, unhealthy) are not pending: the
// detectors report them as findings.
func Pending(r model.Report) []string {
	names := map[model.ServiceID]string{}
	for _, s := range r.Services {
		names[s.ID] = s.Name
	}
	var out []string
	for _, o := range r.Observations {
		if o.Kind != model.ObsContainerState {
			continue
		}
		var st model.ContainerState
		if err := o.Decode(&st); err != nil {
			continue
		}
		name := names[o.Service]
		if name == "" {
			name = string(o.Service)
		}
		switch {
		case st.Status == "created":
			out = append(out, name+": created, not started")
		case st.Restarting || st.Status == "restarting":
			out = append(out, name+": restarting")
		case st.Running && st.Health == "starting":
			out = append(out, name+": health check starting")
		case st.Status == "removing":
			out = append(out, name+": being removed")
		}
	}
	slices.Sort(out)
	return out
}
