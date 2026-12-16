package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/causewalk/causewalk/internal/engine"
	"github.com/causewalk/causewalk/internal/report"
)

func newGraphCmd(d deps) *cobra.Command {
	var (
		f        collectFlags
		output   string
		weak     bool
		evidence bool
	)
	cmd := &cobra.Command{
		Use:   "graph",
		Short: "Show which services depend on which",
		Long: "Graph scans the targets and prints the dependency graph. Edges come from\n" +
			"Compose depends_on and causewalk.depends-on labels (high confidence), Nginx\n" +
			"upstream/proxy_pass (high), host names in environment variables (medium) and TCP\n" +
			"connections open at scan time (medium). --weak adds guesses from shared Docker\n" +
			"networks (low); diagnosis never relies on those.\n\n" +
			"Environment values are read only to find host names: graph never stores or prints\n" +
			"them. Like every command it is read-only.",
		Example: "  causewalk graph\n  causewalk graph -o tree\n  causewalk graph --evidence\n  causewalk graph -o dot | dot -Tsvg > graph.svg\n" +
			"  causewalk graph -o mermaid > graph.mmd\n  causewalk graph -t prod-app -o json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			switch output {
			case "text", "tree", "json", "dot", "mermaid":
			default:
				return usageError{fmt.Errorf("invalid --output %q (want text, tree, json, dot or mermaid)", output)}
			}
			eng, req, cleanup, err := d.prepare(&f)
			if err != nil {
				return err
			}
			defer cleanup()
			req.LogTail = -1 // logs are not needed for the graph
			req.WeakEdges = weak
			r, err := eng.Graph(cmd.Context(), req)
			if err != nil {
				return usageError{err}
			}

			out := cmd.OutOrStdout()
			switch output {
			case "json":
				err = report.JSON(out, r)
			case "dot":
				err = report.GraphDOT(out, r)
			case "mermaid":
				err = report.GraphMermaid(out, r)
			default:
				style, serr := styleFor(f.color, out, d.getenv)
				if serr != nil {
					return serr
				}
				gopt := report.GraphOptions{Style: style, Evidence: evidence}
				if output == "tree" {
					err = report.GraphTree(out, r, gopt)
				} else {
					err = report.GraphText(out, r, gopt)
				}
			}
			if err != nil {
				return err
			}
			if engine.UnreachableEverywhere(r) {
				return exitError{code: ExitConnection, msg: "could not connect to any target"}
			}
			return nil
		},
	}
	f.registerCollect(cmd)
	cmd.Flags().StringVarP(&output, "output", "o", "text", "output format: text, tree (entry points down to what they depend on), json, dot (Graphviz) or mermaid")
	cmd.Flags().BoolVar(&weak, "weak", false, "also add low-confidence edges from shared Docker networks")
	cmd.Flags().BoolVar(&evidence, "evidence", false, "print why each edge exists (text and tree output)")
	_ = cmd.Flags().MarkHidden("log-lines")
	return cmd
}
