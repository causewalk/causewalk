# Kubernetes

Causewalk reads a Kubernetes cluster with your own `kubectl` and kubeconfig. It runs only `kubectl get` and `kubectl logs`, always with an explicit `--context`, and changes nothing in the cluster.

## Add a cluster

```bash
kubectl config get-contexts                       # the context names you can use
causewalk target add prod-k8s --kube-context prod-eks
causewalk diagnose -t prod-k8s
```

- `--namespace shop --namespace payments` limits the scan (repeatable). Without it Causewalk reads all namespaces, which needs cluster-wide list permission.
- `--ssh HOST` together with `--kube-context` runs kubectl on that host with its kubeconfig, e.g. a bastion or a k3s node. Without it, kubectl runs on this machine.
- The context is always passed explicitly. Switching your shell's current context never changes what a saved target scans.

In `causewalk.yaml`:

```yaml
environments:
  production:
    targets:
      - name: prod-k8s
        local: true                 # kubectl runs here (or: ssh: bastion)
        kubernetes:
          context: prod-eks
          namespaces: [shop, payments]   # optional; default: all
```

A target with `kubernetes:` is a cluster: only the `kubernetes` provider runs on it. To also check the machine kubectl runs on, list the providers you want: `providers: [kubernetes, linux]`.

### Authentication

kubectl authenticates exactly as in your shell: OIDC, `aws eks get-token`, `gke-gcloud-auth-plugin` and `kubelogin` work unchanged. For that, a local kubectl gets `HOME`, `USER`, `KUBECONFIG`, `KUBECACHEDIR` and the `AWS_*`, `AZURE_*`, `CLOUDSDK_*` and `GOOGLE_*` variables. No other command Causewalk runs gets them, and they never appear in output. Over SSH, kubectl uses the SSH user's `~/.kube/config`; variables set only in that user's shell profile are not read.

### Permissions

A read-only role is enough. Causewalk needs `get` and `list` on `pods`, `pods/log`, `deployments`, `statefulsets`, `daemonsets`, `jobs`, `services` and `events`. The built-in `view` ClusterRole covers this. Anything forbidden becomes a "Not checked" line naming what is missing; the rest of the scan continues.

## What is read

| | |
|---|---|
| Workloads | Deployments, StatefulSets, DaemonSets, Jobs and pods without a controller. Each one is a service `<target>/workload/<namespace>.<name>`. Its type (postgres, redis, spring-boot …) comes from the first container's image, or from a `causewalk.type` label on the pod template. Succeeded pods are skipped. |
| Pods | Phase, readiness, scheduling conditions, and each container's state, restart count, last termination (reason, exit code, time), memory limit and probes. |
| Events | Events in the time window about the workload and its pods. The API server keeps events for about an hour by default, so older history comes from restart counts and last terminations. |
| Logs | Up to 2 pods per workload, problem pods first, and at most 40 containers per scan: the window's lines, plus the end of the previous instance of restarted containers, where a crash's reason usually is. |
| Dependencies | Literal `env` values of the pod template (never `valueFrom` Secrets) that name a host, resolved as cluster DNS does (`postgres`, `postgres.shop`, `postgres.shop.svc.cluster.local`, `postgres-0.postgres.shop.svc…`) to a Service and to the workloads its selector picks. Only the host, port and variable name are kept. |

## Findings

| Rule | What it means |
|---|---|
| `kubernetes.crash-loop` | A container waits in CrashLoopBackOff (symptom; OOM kills, configuration errors or failing dependencies explain it) |
| `kubernetes.image-pull-failed` | ErrImagePull / ImagePullBackOff: wrong tag, missing pull secret, registry unreachable |
| `kubernetes.container-config-error` | CreateContainerConfigError and similar, or a volume that cannot be mounted: usually a missing Secret or ConfigMap |
| `kubernetes.oom-killed` | A container was OOMKilled in the window, or is crash-looping after one |
| `kubernetes.probe-failing` | Unhealthy events: liveness or startup probe failures (error, containers restart) or readiness only (warning) |
| `kubernetes.unschedulable` | A pod is Pending and no node can take it (resources, taints, affinity) |
| `kubernetes.replicas-unavailable` | Fewer available replicas than desired, or a rollout past its progress deadline (symptom) |

The log rules written for containers also run on pod logs, for example Redis AOF corruption, PostgreSQL start-up failures, Spring Boot bean and Flyway errors, and connection refused or DNS failures. Correlation links findings along dependencies. If `api` cannot become ready because `postgres` was OOMKilled, the OOM kill is reported as the root cause and `api` as its impact.

Suggested steps are `kubectl` commands with the target's context and namespace, for you to run.

## Not yet

- ConfigMaps from `envFrom` as dependencies, Ingress → Service edges, node conditions (MemoryPressure, DiskPressure), and CronJobs grouped as one workload.
- Large clusters: `kubectl get` output is capped at 32 MiB. Beyond that, list namespaces.
