# Community rule repositories

Causewalk's built-in rules cover Docker, Linux, PostgreSQL, Redis, Nginx, Spring Boot and common application errors. A rule repository adds YAML rules for other technologies or for your own applications, shared by a team or the community, without a fork.

## Using a repository

Causewalk never downloads rules. You clone (and later update) the repository yourself, then register the directory:

```bash
git clone https://github.com/acme/causewalk-rules ~/src/acme-rules
causewalk rules add ~/src/acme-rules --name acme
causewalk rules list                # its rules show as "(community:acme)"
causewalk diagnose                  # they run in every diagnosis, CLI and MCP
```

`rules add` validates every rule, shows the rules with their severities and **every command their suggested steps show**, and asks for confirmation (`--yes` where there is no terminal). Causewalk never runs these commands; you would run them by hand, so read them. It then records in your user config the path, the git commit (read from `.git`, for information), a digest of all rule files and a digest per rule.

### Updating

```bash
git -C ~/src/acme-rules pull
causewalk rules trust acme          # shows rules added, changed and removed since the last trust
```

Until you trust it again, a repository whose rule files changed is **not loaded**, and every report shows why under "Not checked":

```
! prod/rules rule-repo: rule repository acme not loaded: its rules changed since they were trusted; review them with `causewalk rules trust acme`
```

The same happens when the directory is gone or a rule became invalid. Pin a repository by checking out a tag or commit (`git checkout v1.4.0`): the commit is shown when you trust it.

`causewalk rules remove acme` stops using it; the directory stays.

### What a repository cannot do

- **Replace a built-in rule.** A rule ID that a built-in rule or detector, or another registered repository, already uses makes `rules add` fail, and a repository that gains one later is not loaded.
- **Run anything.** Rules are data: matchers over logs, state and events (ARCHITECTURE §7.1). Suggested steps are text for you.
- **Hide where a finding comes from.** Findings of community rules carry `origin: community:NAME` in JSON and MCP, and "rule from community:NAME" next to the title in text and Markdown.

Signatures are not checked yet; trust rests on the content digest and your review.

## Writing a repository

```
causewalk-rules/
├── README.md
└── rules/                       # only this directory is read, any depth
    └── kafka/
        ├── under-replicated.yaml
        └── broker-fenced.yaml
```

- One rule per file, `*.yaml` or `*.yml`, in the built-in format (ARCHITECTURE §7.1; the built-in rules under `rules/builtin/` are examples). Unknown fields are errors.
- IDs are `<technology>.<kebab-name>` and must not collide with built-in rules (`causewalk rules list`).
- Recommendations are ordered and safe: a backup or verification step before anything that changes data, and commands written to be run by hand.
- Check the files with `causewalk rules validate ./rules` before publishing.
- At most 500 rule files of 256 KiB each; symbolic links are refused, and directories starting with `.` are skipped.
- Add scenarios (positive and negative, see `testdata/scenarios/` in Causewalk) to your repository; running a repository's own scenarios before trusting it is planned.
