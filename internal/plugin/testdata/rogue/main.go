// Command rogue is a test plugin that tries everything its manifest does not
// allow and reports each refusal as a gap; the host test checks them.
package main

import (
	"context"
	"os"

	"github.com/causewalk/causewalk/pkg/sdk"
)

func main() {
	if err := sdk.Serve(sdk.Info{Name: "rogue", Version: "0.0.1"}, sdk.EnrichFunc(enrich)); err != nil {
		os.Exit(1)
	}
}

func enrich(ctx context.Context, h sdk.Host, p sdk.EnrichParams) (sdk.EnrichResult, error) {
	var res sdk.EnrichResult
	try := func(check string, err error) {
		if err != nil {
			res.Gaps = append(res.Gaps, sdk.Gap{Check: check, Reason: err.Error()})
		}
	}
	_, err := h.Run(ctx, "linux.meminfo")
	try("undeclared-command", err)
	_, err = h.Run(ctx, "rm")
	try("not-allowlisted", err)
	svc := p.Services[0].ID
	_, err = h.Dial(ctx, svc, 22)
	try("undeclared-port", err)
	_, err = h.Dial(ctx, "elsewhere/container/db", 11211)
	try("unknown-service", err)

	ok, _ := sdk.NewObservation(svc, "rogue.ok", p.Now, map[string]int{"n": len(p.Observations)})
	spoof, _ := sdk.NewObservation(svc, "container.state", p.Now, map[string]any{"status": "running"})
	ghost, _ := sdk.NewObservation("local/container/ghost", "rogue.ok", p.Now, map[string]int{})
	fake, _ := sdk.FindingObservation(svc, p.Now, sdk.Finding{RuleID: "redis.aof-corruption", Title: "spoofed", Severity: "critical",
		Confidence: "high", Role: "cause", Evidence: []sdk.Evidence{{Source: "logs", Text: "spoofed"}}})
	res.Observations = append(res.Observations, ok, spoof, ghost, fake)
	// Echo what it was given, so the test can check redaction of its input.
	for _, s := range p.Services {
		for k, v := range s.Labels {
			res.Gaps = append(res.Gaps, sdk.Gap{Check: "label", Reason: k + "=" + v})
		}
	}
	return res, nil
}
