package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A saved Kubernetes target is scanned with the kubectl found on PATH (a
// script here), through the real local executor: only the cluster is
// checked, the kubeconfig environment reaches kubectl and nothing else does.
func TestKubernetesTarget(t *testing.T) {
	bin := t.TempDir()
	fixture, err := filepath.Abs("../providers/kubernetes/testdata/cluster.json")
	if err != nil {
		t.Fatal(err)
	}
	envLog := filepath.Join(bin, "env.txt")
	script := "#!/bin/sh\n" +
		"env > '" + envLog + "'\n" +
		"case \" $* \" in\n" +
		"  *' get '*) cat '" + fixture + "' ;;\n" +
		"  *' --previous '*) echo '2026-12-10T08:56:30.000Z FATAL:  could not map anonymous shared memory: Cannot allocate memory' ;;\n" +
		"  *' logs '*) echo '2026-12-10T08:58:00.000Z started' ;;\n" +
		"  *) echo \"unexpected: $*\" >&2; exit 1 ;;\n" +
		"esac\n"
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("KUBECONFIG", "/tmp/kubeconfig-test")
	t.Setenv("GITHUB_TOKEN", "ghp_should_not_reach_kubectl")

	cfg := filepath.Join(t.TempDir(), "config.yaml")
	d := testDeps("unix:///nonexistent/docker.sock")
	d.configPath = func() (string, error) { return cfg, nil }
	run := func(args ...string) (string, int) {
		var out, errOut bytes.Buffer
		code := runWith(args, &out, &errOut, d)
		return out.String() + errOut.String(), code
	}

	out, code := run("target", "add", "prod-k8s", "--kube-context", "arn:aws:eks:eu-west-1:123456789012:cluster/prod", "--namespace", "shop")
	if code != ExitOK || !strings.Contains(out, "Kubernetes context arn:aws:eks:eu-west-1:123456789012:cluster/prod, namespaces shop; kubectl on this machine") {
		t.Fatalf("target add: exit %d\n%s", code, out)
	}
	if out, code := run("target", "add", "bad", "--namespace", "shop"); code != ExitUsage || !strings.Contains(out, "--ssh or --kube-context") {
		t.Fatalf("namespace without context: exit %d\n%s", code, out)
	}
	if out, _ := run("target", "list"); !strings.Contains(out, "kubernetes arn:aws:eks:eu-west-1:123456789012:cluster/prod (shop)") {
		t.Fatalf("target list:\n%s", out)
	}

	out, code = run("diagnose", "-t", "prod-k8s", "--color", "never", "--fail-on", "error")
	if code != ExitFindings {
		t.Fatalf("diagnose: exit %d\n%s", code, out)
	}
	for _, want := range []string{
		"Container postgres was killed for exceeding its memory limit",
		"Service:   shop.postgres (postgres)",
		"memory limit 256Mi",
		"$ kubectl --context=arn:aws:eks:eu-west-1:123456789012:cluster/prod -n shop describe pod postgres-0",
		"shop.api · Container api keeps crashing (CrashLoopBackOff) ← Container postgres was killed",
		"env DATABASE_URL of container api points at postgres.shop.svc.cluster.local:5432 (Service shop/postgres)",
		"1 root-cause candidate",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("diagnose output lacks %q:\n%s", want, out)
		}
	}
	// Only the cluster: no Docker or Linux provider on a Kubernetes target.
	if strings.Contains(out, "docker.sock") || strings.Contains(out, "Not checked") {
		t.Errorf("other providers ran on a Kubernetes target:\n%s", out)
	}

	env, err := os.ReadFile(envLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(env), "KUBECONFIG=/tmp/kubeconfig-test") || strings.Contains(string(env), "GITHUB_TOKEN") {
		t.Errorf("kubectl environment:\n%s", env)
	}

	out, code = run("graph", "-t", "prod-k8s", "-o", "mermaid")
	if code != ExitOK || !strings.Contains(out, "shop.api") || !strings.Contains(out, "shop.postgres") {
		t.Fatalf("graph: exit %d\n%s", code, out)
	}
}
