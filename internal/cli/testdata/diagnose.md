## Causewalk diagnosis

Generated 2026-12-09 10:00:00 UTC · target `local` · 4 services · 34 rules checked · Causewalk test

**1 root-cause candidate, 4 related findings, 0 unexplained findings.**

> Findings are candidates based on the evidence shown; verify before acting. Causewalk only reads: suggested steps are never run.

### Likely root cause

#### CRITICAL · Redis AOF corruption

- **Confidence:** high
- **Service:** kfks-redis-1 (redis) · compose kfks · target local
- **Impact:** kfks-redis-1 → kfks-backend-1 → kfks-nginx-1 (weakest link medium)

**Evidence**

```text
[logs 2026-12-09 09:54:00 UTC] 1:M 09 Dec 2026 09:54:00.130 # Bad file format reading the append only file appendonly.aof.1.incr.aof: make a backup of your AOF file, then use ./redis-check-aof --fix <filename.manifest>
[state] container status restarting
[state] container restart count 14
```

**Suggested steps** (run manually, in order)

1. Stop the automatic restarts first (set the restart policy to "no" or stop the container) so nothing touches the data volume while you investigate.
2. Back up the whole Redis data directory (including appendonlydir/) before any repair.
3. Check the AOF on the backup copy, not on the original.

   ```sh
   redis-check-aof appendonlydir/appendonly.aof.manifest
   ```

4. Decide between truncating the damaged tail (redis-check-aof --fix) and restoring from an RDB snapshot; both can lose recent writes.

**Verify**

- Redis is running and its health check is healthy for at least 2 minutes.
- Services that depend on Redis are healthy again.

### Explained by other findings

| Severity | Service | Finding | Likely caused by |
|---|---|---|---|
| ERROR | kfks-backend-1 | Connections to a dependency refused | Redis AOF corruption on kfks-redis-1 |
| ERROR | kfks-redis-1 | Container restart loop | Redis AOF corruption on kfks-redis-1 |
| ERROR | kfks-backend-1 | Container health check failing | Redis AOF corruption on kfks-redis-1 |
| ERROR | kfks-nginx-1 | nginx cannot reach its upstream | Connections to a dependency refused on kfks-backend-1; Container health check failing on kfks-backend-1 |

<details><summary>Why these links</summary>

- **kfks-backend-1 · Connections to a dependency refused**
  - why (high): kfks-backend-1 depends on kfks-redis-1 (compose_depends_on, high confidence: backend depends_on redis (service_started)), and kfks-redis-1 showed problems 1m earlier; Redis AOF corruption likely explains it
- **kfks-redis-1 · Container restart loop**
  - why (high): same service kfks-redis-1: Redis AOF corruption likely explains Container restart loop
- **kfks-backend-1 · Container health check failing**
  - why (medium): kfks-backend-1 depends on kfks-redis-1 (compose_depends_on, high confidence: backend depends_on redis (service_started)); Redis AOF corruption likely explains it (link confidence medium: no log or event timestamps confirm the order)
- **kfks-nginx-1 · nginx cannot reach its upstream**
  - why (medium): kfks-nginx-1 depends on kfks-backend-1 (compose_depends_on, high confidence: nginx depends_on backend (service_started)), and kfks-backend-1 showed problems 1m earlier; Connections to a dependency refused likely explains it (link confidence medium: the cause finding has medium confidence)
  - why (medium): kfks-nginx-1 depends on kfks-backend-1 (compose_depends_on, high confidence: nginx depends_on backend (service_started)); Container health check failing likely explains it (link confidence medium: no log or event timestamps confirm the order)

</details>
