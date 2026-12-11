# CI/CD: verify a deploy

`causewalk verify` is a gate for the end of a deploy job. It diagnoses the target repeatedly until every container has settled and no finding is at or above `--fail-on`, or until `--timeout`:

```bash
causewalk verify -t deploy@app1.example.com --timeout 3m
```

- **Settled** means no container is `created`, `restarting`, or has a health check still `starting`. A stack that is still coming up gets time; one that stays broken fails.
- **Failed** states (exited with an error, `unhealthy`, OOM-killed, declared HTTP endpoints answering 5xx) are findings, so they fail the gate once they are at or above `--fail-on` (default `error`) when the timeout ends.
- Logs and events are read from the last `--since` (default `5m` for verify), so errors from before the deploy do not fail it. Container history (restart count, exit codes) still counts: a container that restarted in a loop before settling shows as a restart-loop finding.
- Like every command, verify only reads. It never restarts or rolls back anything.

| Flag | Default | Meaning |
|---|---|---|
| `--timeout` | `3m` | how long to wait (max `1h`) |
| `--interval` | `10s` | pause between rounds |
| `--fail-on` | `error` | lowest severity that fails: `info`, `warning`, `error`, `critical` |
| `--since` | `5m` | log and event window |
| `-o json` | text | print the last report as JSON (same schema as `diagnose -o json`) |
| `-o markdown` | text | print the last report as Markdown, e.g. for the job summary |
| `-q` | off | no progress lines |

Progress goes to stderr, one line per round that did not pass:

```
round 1 (0s): 2 services not settled (api: health check starting, worker: restarting)
round 2 (10s): 1 service not settled (api: health check starting)
✓ verify passed after 20s (round 3)
```

The last report goes to stdout, so `-o json > verify.json` keeps it as a build artifact.

Exit codes: `0` passed · `1` findings at or above `--fail-on`, or services not settled at the timeout · `2` usage error · `3` no target reachable · `4` internal error.

`diagnose` has the same `--fail-on` (default `critical` there) for a one-shot check without waiting.

## GitHub Actions

The runner reaches the server over SSH, as you would: a deploy key in the SSH agent and the server's host key in `known_hosts`. Causewalk never accepts unknown host keys on its own, so pin the key in a secret (output of `ssh-keyscan -t ed25519 app1.example.com`, checked against the server).

```yaml
name: deploy

on:
  push:
    branches: [main]

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # … your deploy steps (docker compose pull && up -d over SSH, etc.) …

      - uses: actions/setup-go@v5
        with:
          go-version: "1.26"
      - name: Install Causewalk
        run: go install github.com/causewalk/causewalk/cmd/causewalk@latest

      - name: SSH access for verification
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_SSH_KEY }}
          KNOWN_HOSTS: ${{ secrets.DEPLOY_KNOWN_HOSTS }}
        run: |
          mkdir -p ~/.ssh && chmod 700 ~/.ssh
          printf '%s\n' "$KNOWN_HOSTS" > ~/.ssh/known_hosts
          eval "$(ssh-agent -s)"
          printf '%s\n' "$DEPLOY_KEY" | ssh-add -
          echo "SSH_AUTH_SOCK=$SSH_AUTH_SOCK" >> "$GITHUB_ENV"

      - name: Verify the deploy
        run: causewalk verify -t deploy@app1.example.com --timeout 3m -o json > verify.json

      - name: Summarize the diagnosis
        if: failure()
        run: causewalk diagnose -t deploy@app1.example.com --since 10m -o markdown >> "$GITHUB_STEP_SUMMARY"

      - name: Keep the report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: causewalk-verify
          path: verify.json
```

Notes:

- The SSH user needs read access to the Docker socket (member of the `docker` group); see the main README for what Causewalk runs.
- For several hosts, define them in a `causewalk.yaml` environment in the repository and run `causewalk verify --env production`.
- When verify fails, the summary step adds a Markdown diagnosis (root cause, evidence, suggested steps) to the job page. To get the summary from the verify run itself instead of a second scan, run `causewalk verify … -o markdown >> "$GITHUB_STEP_SUMMARY"`.
- The report is redacted like every Causewalk output, but it still names hosts, containers and images; treat the artifact as internal.
- Declared HTTP health endpoints ([services.md](services.md)) in the workspace file are checked in every round too, which makes verify an end-to-end smoke test.
