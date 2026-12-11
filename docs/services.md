# Declared services: PostgreSQL, Redis and HTTP endpoints outside containers

Causewalk discovers containers and systemd units by itself. A PostgreSQL or Redis installed directly on a host, or the health URL of an application, it cannot find: you declare them once, and every scan of the target checks them.

```bash
# On a saved SSH target (causewalk target add db1 --ssh deploy@db1)
causewalk service add billing-db -t db1 --type postgres --address 127.0.0.1:5432 \
  --user causewalk --password keyring://billing-db
causewalk service add cache -t db1 --type redis --address 127.0.0.1:6379
causewalk service add api-health -t db1 --type http --url http://127.0.0.1:8080/actuator/health

# On this machine
causewalk service add grafana -t local --type http --url http://127.0.0.1:3000/api/health

causewalk service list
causewalk diagnose -t db1
causewalk service remove cache -t db1
```

Addresses and URLs are **seen from the target**. Over SSH, `127.0.0.1` is the remote host itself and names resolve there (Causewalk opens the connection through the SSH session, like `ssh -L`), so services that listen only on localhost need no open port.

## What is checked

| Type | Check | Then |
|---|---|---|
| `postgres` | TCP connect to `address` | with a login (`--user`, optional `--password keyring://NAME`) the PostgreSQL checks run as for containers ([postgres.md](postgres.md)); without one, a gap says so |
| `redis` | TCP connect to `address` | the Redis checks run as for containers, without a password unless `--password` is given ([redis.md](redis.md)) |
| `http` | one `GET url` | the status must be 200–399, or one of `--expect-status` |

The HTTP check sends no credentials, cookies or custom headers (only `User-Agent: causewalk`), does not follow redirects (a 302 counts as healthy), ignores the proxy settings of this machine and times out after 5 s to connect and 10 s in all. For text and JSON answers it keeps the first 300 characters of the body, redacted, as evidence: health endpoints such as Spring Boot's `/actuator/health` name the failing component there.

Findings:

- `endpoint.unreachable` (cause, error): no TCP connection or no HTTP response, with the error (`connection refused`, `timeout`, TLS).
- `endpoint.http-unhealthy` (either; error for 5xx, warning for 4xx): unexpected status, with the start of the body.

## Options

| Flag | Types | Meaning |
|---|---|---|
| `--address HOST:PORT` | postgres, redis | where it listens, from the target |
| `--url URL` | http | `http://` or `https://`; no `user:password@`, and no URL that looks like it carries a token (`?token=…`): use an unauthenticated health URL |
| `--expect-status 200,401` | http | status codes that mean healthy (e.g. 401 for an API that always wants a login) |
| `--tls-skip-verify` | http | accept self-signed certificates of internal services |
| `--user`, `--password keyring://NAME` | postgres, redis | login, stored as a `postgres:` / `redis:` entry for the service |
| `--database` | postgres | database to connect to (default `postgres`) |

## Where it is stored

`causewalk service add` writes to the user config file (`~/.config/causewalk/config.yaml`). Services of this machine go under `local:`, others under their saved target. The same `services:` list works in `causewalk.yaml` targets:

```yaml
environments:
  production:
    targets:
      - name: db1
        ssh: deploy@db1
        services:
          - name: billing-db
            type: postgres
            address: 127.0.0.1:5432
          - name: api-health
            type: http
            url: https://127.0.0.1:8443/health
            expect_status: [200]
            tls_skip_verify: true
        postgres:
          - service: billing-db
            user: causewalk
            password: keyring://billing-db
```

A target with `providers:` set must list `endpoint` for its services to be checked.

## Troubleshooting

| Finding or gap | Fix |
|---|---|
| `connection refused` | the service is down or listens on another port; `ss -ltnp` on the target |
| `timeout` | a firewall drops the connection, or the host is down |
| `TLS certificate not trusted` | add `--tls-skip-verify` for a self-signed internal service |
| HTTP 401/403 | the URL needs a login, which Causewalk does not send: use an unauthenticated health URL or `--expect-status` |
| `no login configured for billing-db` | re-add the service with `--user` (and `--password keyring://NAME`) |
