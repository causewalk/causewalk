# Redis checks

Causewalk finds Redis (and Valkey) containers by image and reads their state with `INFO` and `ACL LOG`. Redis runs without a password by default, so **no configuration is needed** unless yours has one.

What it checks:

| Rule | Fires when |
|---|---|
| `redis.maxmemory-reached` | used memory ≥ 90% of `maxmemory` (error ≥ 98%; critical when the policy is `noeviction`, because writes are then refused) |
| `redis.persistence-failing` | the last RDB save, AOF write or AOF rewrite failed (`INFO persistence` status `err`) |
| `redis.auth-failures` | `ACL LOG` has failed logins from the last 30 minutes, with user and client address |
| `app.redis-auth-failed` | a service logs `WRONGPASS`, `NOAUTH` or `invalid password` (log rule, no Redis login needed) |

The log rules `redis.aof-corruption` and `redis.rdb-load-failure` also need no login.

## Redis with a password

Store the password in the OS keyring and tell the target which one to use:

```bash
causewalk secret set prod-redis
```

```yaml
targets:
  - name: prod-app
    connection:
      type: ssh
      host: deploy@prod-app
    redis:
      - service: "*"                  # container name, Compose service or "*"
        password: keyring://prod-redis
      - service: sessions
        user: monitor                 # ACL user (Redis 6+); needs a password
        password: keyring://prod-redis-monitor
        port: 6380                    # port inside the container (default 6379)
```

The same `redis:` list works in `causewalk.yaml` targets. An entry naming the container wins over one naming its Compose service, which wins over `*`. Without a matching entry Causewalk connects without a password; if Redis requires one, it reports a gap telling you to add an entry.

A dedicated ACL user only needs what Causewalk sends:

```
ACL SETUSER monitor on >choose-a-password -@all +info +acl|log
```

Without `+acl|log` the other checks run and a gap says failed logins were not checked.

## What is sent

Exactly these commands, nothing else:

1. `AUTH [user] password` — only when an entry has a password;
2. `INFO`;
3. `ACL LOG 32` — Redis 6 and newer (reads the log; it never resets it).

Causewalk uses its own minimal Redis protocol client for this rather than a client library, which would send handshake commands of its own (`HELLO`, `CLIENT SETINFO`). It connects like the PostgreSQL checks do — through the target's connection (an SSH channel for remote targets), to the host network, a published port, then the container IP (see [postgres.md](postgres.md#how-it-connects)). TLS-only Redis is not supported yet.

## What ends up in reports

The `redis.status` observation holds version, role, client counts, memory and eviction numbers, persistence status and the failed-login entries of `ACL LOG` (user name, client address, count, age). No keys or values are read. Snapshots do not store it.

## Troubleshooting

| Gap under *Not checked* | Fix |
|---|---|
| `Redis requires authentication; add a redis entry …` | add a `redis:` entry with `password: keyring://NAME` |
| `Redis rejected the login …` | check the keyring entry (`causewalk secret set NAME`) and the user |
| `… this Redis has none set; remove password from the entry` | the entry has a password, the server has none |
| `user … may not run INFO` | `ACL SETUSER … +info` |
| `ACL LOG not readable …` | `ACL SETUSER … +acl\|log`, or ignore |
| `cannot reach Redis: …` | publish the port, or set `port:` if Redis does not listen on 6379 |
