# PostgreSQL checks

Causewalk finds PostgreSQL containers on its own (by image). To look *inside* them — connections, long-running queries, sessions idle in transaction, lock waits, replication — it needs a login. You give it one per target; the password stays in your OS keyring.

What it checks:

| Rule | Fires when |
|---|---|
| `postgres.connections-near-limit` | client sessions use ≥ 85% of the slots ordinary roles may use (error ≥ 95%, critical when all are taken) |
| `postgres.long-running-query` | a statement has been running ≥ 5 min (error ≥ 1 h); sessions only waiting for a lock are left to the next rule |
| `postgres.lock-wait` | a session has waited ≥ 30 s for a lock (error ≥ 5 min); the evidence names the blocking session and what it is doing |
| `postgres.idle-in-transaction` | a session has been idle inside a transaction ≥ 5 min (error ≥ 1 h or when it blocks others) |
| `postgres.replication-lag` | a standby replays ≥ 60 s late (error ≥ 10 min) or is not streaming, seen from the primary or the standby |

The log-based rules (`postgres.too-many-connections`, `postgres.startup-failure`) need no login.

## 1. Create a monitoring role

Run this once on each server, as a superuser. `pg_monitor` lets the role read every session's state and statement; it cannot change data.

```sql
CREATE ROLE causewalk LOGIN PASSWORD 'choose-a-password';
GRANT pg_monitor TO causewalk;
```

For a container, for example:

```bash
docker exec -it shop-db-1 psql -U postgres -c "CREATE ROLE causewalk LOGIN PASSWORD 'choose-a-password'" -c "GRANT pg_monitor TO causewalk"
```

Without `pg_monitor` the checks still run, but other roles' statements and waits are hidden; Causewalk then reports a gap saying so.

Causewalk connects like any client, so `pg_hba.conf` must allow the role from the address it comes from (see [How it connects](#how-it-connects)). The official `postgres` image allows password logins from any address (`host all all all scram-sha-256`).

## 2. Store the password in the OS keyring

```bash
causewalk secret set prod-pg
```

It asks for the password without echoing it (or reads the first line of stdin: `printf '%s' "$PW" | causewalk secret set prod-pg`). The password goes to the macOS Keychain or, on Linux, the Secret Service (GNOME Keyring, KWallet). It is never written to a Causewalk file and never printed. `causewalk secret delete prod-pg` removes it.

## 3. Tell the target which login to use

In `~/.config/causewalk/config.yaml` (saved targets):

```yaml
targets:
  - name: prod-app
    connection:
      type: ssh
      host: deploy@prod-app
    postgres:
      - service: "*"                 # every PostgreSQL container on this target
        user: causewalk
        password: keyring://prod-pg
```

or in `causewalk.yaml`:

```yaml
environments:
  production:
    targets:
      - name: prod-app
        ssh: deploy@prod-app
        postgres:
          - service: shop-db         # container name or Compose service name
            user: causewalk
            password: keyring://prod-pg
          - service: "*"             # the rest
            user: causewalk
            password: keyring://prod-pg-other
            database: postgres       # default postgres
            sslmode: prefer          # disable | allow | prefer (default) | require
            port: 5432               # port inside the container (default 5432)
```

An entry naming the container wins over one naming its Compose service, which wins over `*`. `password` must be `keyring://NAME` or left out (for roles that need none); a plain password is rejected when the file is read.

Then run `causewalk diagnose -t prod-app` (or `--env production`) as usual. PostgreSQL containers without a matching entry are listed once under *Not checked*.

## How it connects

Causewalk never runs `psql` or `docker exec`. It opens a PostgreSQL connection through the same path as everything else: locally, or over the SSH connection to the target (a `direct-tcpip` channel), so the database port does not need to be reachable from your machine. It tries, in order, until one answers:

1. `127.0.0.1:<port>` for containers on the host network;
2. each published port (`0.0.0.0` → `127.0.0.1`, `::` → `::1`);
3. each container IP on its Docker networks (works on a Linux Docker host, not with Docker Desktop on macOS — publish the port there).

For `pg_hba.conf`, the client address is therefore `127.0.0.1` / the Docker bridge gateway, as seen by the server.

The session is read-only and short: `default_transaction_read_only=on`, `statement_timeout=5s`, `lock_timeout=1s`, `application_name=causewalk`. Only a fixed set of `SELECT`s over `pg_settings`, `pg_stat_activity`, `pg_stat_replication` and `pg_stat_wal_receiver` is sent. `~/.pgpass`, `pg_service.conf` and `PGHOST`/`PGPASSWORD` are ignored. PostgreSQL 10 or newer is needed.

## What ends up in reports

The `postgres.status` observation holds settings, connection counts, the top clients (user, application, address) and up to 25 sessions with the first 300 characters of their statement. Statements are redacted like everything else (`PASSWORD '…'` in `ALTER ROLE` is masked), but they can contain customer data in literals: keep that in mind before sharing a JSON report or using MCP. Snapshots do not store `postgres.status`.

## Troubleshooting

| Gap under *Not checked* | Fix |
|---|---|
| `no login configured for …` | add a `postgres:` entry (step 3) |
| `secret not found in keyring: NAME` | `causewalk secret set NAME` on the machine that runs Causewalk |
| `password authentication failed for user …` | check the role's password and the keyring entry |
| `login refused by pg_hba.conf …` | allow the role from the address in the message |
| `cannot reach PostgreSQL: …` | publish the port, or run against the Docker host itself |
| `role … cannot see other roles' sessions` | `GRANT pg_monitor TO causewalk;` |
| Linux: `store secret … in the OS keyring: … dbus …` | a Secret Service (e.g. `gnome-keyring`) must run in your session; headless servers usually have none |
