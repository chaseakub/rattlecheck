# rattlecheck

RattleCheck catches the Supabase security holes your AI coding agent writes, before they ship.

Review Supabase SQL migrations for row-level security (RLS) policy mistakes and column grants before merging a PR. The CLI and MCP server read local migration files without production credentials.

![RattleCheck catching and fixing Supabase migration security holes before commit](docs/assets/rattlecheck-demo.gif)

[**Review Supabase migrations locally with the CLI or MCP server**](https://chaseakub.github.io/rattlecheck/local-supabase-migration-review/). Get the client configuration, compare the base and head of a pull request, and see which column grants change.

[**Would you ship this migration?**](https://chaseakub.github.io/rattlecheck/) Review nine lines of SQL, make the call, and see what happens when a customer hits Save. Try it in your browser.

Can signed-out visitors read the names in your public directory **and** the email addresses you meant to keep private? [See the two grants side by side](https://chaseakub.github.io/rattlecheck/column-permissions/). [RC006](docs/rules/RC006.md) checks for this in your local Supabase migrations.

At closing time, a good manager walks the building and rattles every door to make sure it's locked. rattlecheck does that for your app. It checks every table, function, and rule in your Supabase project the way someone on the outside would, tells you in plain English which doors are open, and gives you the exact fix.

[**Get the pull request check on GitHub Marketplace**](https://github.com/marketplace/actions/rattlecheck-for-supabase-migrations). It reads your migration files with read-only repository access and marks the migration line when it finds a high or critical issue. [See the broad grant fail](https://github.com/chaseakub/rattlecheck/actions/runs/45845966343) and [the narrowed grant pass](https://github.com/chaseakub/rattlecheck/actions/runs/45846092556).

[**Check your own migrations in the browser.**](https://chaseakub.github.io/rattlecheck/check/) Drop your `supabase/migrations` folder on the page and get the same grade the command line gives. It runs on the page, nothing is uploaded, and there is nothing to install.

Run from your Supabase repo root with Node.js 20 or newer:

```bash
npx rattlecheck@latest
```

```
  ┌──────────────────────────────────────────────┐
  │ GRADE  F  Wide open                          │
  │ 3 doors checked, 3 open                      │
  └──────────────────────────────────────────────┘

  CRITICAL Anyone on the internet, using only the key that ships in your website's code,
           can read and change every row in the "_snapshot_orders" table. It was created
           as a copy of another table (CREATE TABLE AS), and copies inherit none of the
           original's security.
           What to do: Lock the copy, or drop it if you no longer need it.

  CRITICAL Anyone on the internet can run the "get_orders" function. It runs with full
           database powers and skips your security rules, so whatever it can read or
           change, anyone can.
           What to do: Stop the public from calling it. If signed-in users need it,
           allow only them.
```

Add `--technical` for file and line, the standards each finding maps to, and the SQL fix.

## Why this exists

Supabase serves your database straight to the browser. That's what makes it fast to build on, and it's why one missed line of SQL can put every customer's data on the open internet. The key that unlocks it ships inside your website's code, so anyone can find it. Apps built in a weekend, by people or by coding agents, ship these holes all the time, and nothing in the normal build process notices.

These incidents in production apps inspired the following rules:

- **A snapshot table, readable by anyone.** Someone made a quick backup copy of a customer table before a risky change (`create table ... as select`). Copies inherit none of the original's security. For a day, every guest name and message in it was readable with nothing but the public key, while the real table was locked tight. (RC001)
- **A helper function that skipped every lock.** A `SECURITY DEFINER` function was written to fetch one customer's data. Postgres lets everyone run new functions by default, and nobody revoked that, so anyone could call it with someone else's id. (RC002)
- **A week of silent failures.** A trigger wrote audit rows to a table locked to the server. Every save by a real user failed and rolled back. Server jobs bypass the lock, so every dashboard stayed green for seven days. (RC004)

## What it checks

| Rule | What it catches | Severity |
|---|---|---|
| [RC001](docs/rules/RC001.md) | A table reachable through the API with row-level security off, including `CREATE TABLE AS` copies | critical |
| [RC002](docs/rules/RC002.md) | A `SECURITY DEFINER` function anyone can call | critical (a warning when it is granted to `anon` by name, or its body turns signed-out callers away) |
| [RC003](docs/rules/RC003.md) | A `SECURITY DEFINER` function without a pinned `search_path` | high |
| [RC004](docs/rules/RC004.md) | A trigger that runs with the user's rights and writes to a server-only table, so user saves fail | high |
| [RC005](docs/rules/RC005.md) | A permissive row policy with an always-true condition on reads or writes | high or warning |
| [RC006](docs/rules/RC006.md) | Anonymous SELECT on public rows includes a private field or covers all current and future columns | high or warning |
| [RC007](docs/rules/RC007.md) | Signed-in SELECT on visible rows includes a field the project explicitly marked private for signed-in users | high |
| [RC101](docs/rules/RC101.md) | **Live:** a table on your running project that hands rows to the public key | critical |

rattlecheck doesn't grep your files. It replays every migration in order, statement by statement, the way Postgres would, so it knows the current state: a revoke from March doesn't count if the function was dropped and re-created in June, and a policy that was later dropped protects nothing.

Grades: **A** nothing open, **B** only things worth a look, **C** one high finding, **D** two or more, **F** anything critical. **N/A** means no objects were checked. Empty or comment-only migration files on their own produce exit code 3.

## For coding agents

Search the [official MCP Registry for `supabase-migration-review`](https://registry.modelcontextprotocol.io/v0.1/servers?search=supabase-migration-review&version=latest). The server ID is `io.github.chaseakub/rattlecheck-supabase-migration-review`. Compatible MCP bundle clients can install the [local extension from the latest release](https://github.com/chaseakub/rattlecheck/releases/latest/download/rattlecheck.mcpb). With Node.js 20 or newer, you can also launch the same server with npm.

**Claude Code**
```bash
claude mcp add rattlecheck -- npx -y rattlecheck@latest mcp
```

**Cursor, Windsurf, and other MCP clients** (`.cursor/mcp.json` or your client's equivalent):
```json
{ "mcpServers": { "rattlecheck": { "command": "npx", "args": ["-y", "rattlecheck@latest", "mcp"] } } }
```

Tools: `scan` (grade, plain-English findings, fix SQL), `explain_rule`, `list_rules`. The server tells the agent to put fixes in a new migration, never to run SQL against production, and never to silence a finding without asking you.

**Install the migration review skill** for Codex, Claude Code, or another supported agent:

```sh
npx skills add chaseakub/rattlecheck --skill rattlecheck
```

In a repo with Supabase migrations, ask your agent: “Review this migration PR with RattleCheck. Did the change affect who can read or write the data?” The skill uses the latest stable CLI. [Read the skill instructions](integrations/claude-code/rattlecheck/SKILL.md).

Other project integrations:

- [Instructions for AGENTS.md or CLAUDE.md](integrations/AGENTS.md)
- [Cursor project rule](integrations/cursor/rattlecheck.mdc)

## Share your grade

```bash
npx rattlecheck@latest --card     # 1200x630 share image: rattlecheck-card.svg
npx rattlecheck@latest --badge    # README badge: rattlecheck-badge.svg
```

The card shows the grade and counts only. It never names a table, a function, or your project, so a failing card doesn't tell anyone where the hole is.

## Publish a public grade

For an open source project, a grade on your own machine is a claim. A grade anyone can check is evidence.

```bash
npx rattlecheck@latest --publish
```

1. Add `"publish": true` to the `rattlecheck.config.json` at the top of your repository, commit it, and push it. For a project in a subfolder, add `"publishDirs": ["apps/api"]` there instead. That line is your consent, and it has to be in the repository itself.
2. Run `npx rattlecheck@latest --publish` from the project folder.
3. Paste the badge it prints into your README.

[![rattlecheck](https://rattlecheck.chase-000.workers.dev/badge/chaseakub/rattlecheck.svg?dir=examples%2Fdemo)](https://rattlecheck.chase-000.workers.dev/r/chaseakub/rattlecheck?dir=examples%2Fdemo) is the grade of [`examples/demo`](examples/demo) in this repository.

How it stays honest:

- **The service does the check, not your machine.** `--publish` sends the repository name and the project folder, nothing else. The service fetches the latest commit on the default branch and runs the same check there, so a grade can't be talked up from a laptop.
- **Opt-in lives at the top of the repository.** A project whose committed config does not opt in is never graded or listed, whoever asks. Remove the line and the next check takes the page down. A config inside a copied or vendored folder can't opt that folder in.
- **Same settings for everyone.** A public grade reads the `allow` list and both private-column declarations from your config. `defaults`, `exposedSchemas` and `migrationRoles` are ignored, so a project can't adjust its way to a better letter. If you rely on one of those locally, the public grade may be lower than the one on your machine.
- **The page never says which door is open.** It shows the grade, how many doors were checked, how many are open, and how many the project marked as open on purpose. No table names, no function names.
- **Exceptions are counted in public.** An A with 40 doors "open on purpose" says so on the page.

Public GitHub repositories with up to 1 MB of migrations. The published grade reads the migrations, not the running database, so it is the static check, not `--live`. A repository that uses `export-ignore` in `.gitattributes` is refused, because that can hide files from the check. The service's code is in [`service/`](service).

## Live check

```bash
npx rattlecheck@latest --live
```

Static checks read your migration files. The live check asks your running project, with only the public key, how many rows each table will hand over. It catches what migrations can't: a policy someone added in the dashboard, or a table that was changed by hand.

- **Your project only.** Before anything else, rattlecheck proves you control the project: either a `SUPABASE_ACCESS_TOKEN` (from `supabase login`) that can see it, or the project's service key in your local `.env`. Without proof, it refuses. There is no flag to skip this.
- **Read-only.** Every table request is a `HEAD` asking for a row count; the one `GET` asks for the list of table names. No rows are downloaded, nothing is written, nothing is stored. Counting is exact, so very large tables can take a moment.
- **Keys go nowhere else.** Your keys are only ever sent to `https://<project-ref>.supabase.co` or a local Supabase on `localhost`, never through a redirect. The URL and keys must come from the same place (all from your environment, or all from your `.env` files), so a repo's `.env` can't point your shell's keys somewhere else.
- **Every table, not just the ones in your migrations.** Tables made in the dashboard or by hand (a quick backup copy, say) never show up in migrations, and they're the likeliest to be left open. With `SUPABASE_ACCESS_TOKEN`, rattlecheck reads the full list of table and view names through Supabase's read-only query endpoint (names only, no rows). Without it, the report says exactly which part it couldn't cover instead of calling it an all-clear.
- **Honest zeros.** A table that returns zero rows is reported as "locked or empty", because from outside those look the same.

The project URL and public key are read from the environment, or from `.env`, `.env.local`, `.env.development` (`SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_URL`, `VITE_SUPABASE_URL`, and the matching `..._ANON_KEY` or `..._PUBLISHABLE_KEY`). Keys are never printed or included in any report.

## In CI

For a standard PR check, [copy the read-only workflow](https://github.com/chaseakub/rattlecheck-action/blob/v1/examples/rattlecheck.yml) into `.github/workflows/rattlecheck.yml`. It fetches `rattlecheck@latest`. [Tell us whether it changed a migration you reviewed](https://github.com/chaseakub/rattlecheck/issues/new?template=migration-review.yml).

To upload SARIF to GitHub code scanning, use this workflow instead:

```yaml
# .github/workflows/rattlecheck.yml
name: rattlecheck
on: [pull_request]
permissions: { contents: read, security-events: write }
jobs:
  rattlecheck:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 22 }
      - run: npx -y rattlecheck@latest --sarif --out rattlecheck.sarif
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: rattlecheck.sarif }
```

Exit codes: `0` nothing open, `1` open door found, `2` usage or config error, `3` migrations could not be parsed (don't trust the result), `4` live check refused, `5` publish refused or failed.

`--json` prints a stable, versioned report (`rattlecheck.report/v1`). `--sarif` prints SARIF 2.1.0 for GitHub code scanning and other security tools. `--fix-sql` writes every suggested fix to one file for review.

For a smaller machine-readable report, run `rattlecheck --format json`. Its `summary` counts high, medium, low and total findings. Each finding includes `ruleId`, `severity`, `file`, `line`, `message` and `suggestion`. Critical and high scanner findings count as high, and warnings count as medium. The report also includes the scanner version, the number of objects checked, and whether the SQL scan completed. A scan that finds a high-severity issue still prints valid JSON and exits with status 1.

## Config

`rattlecheck.config.json` in your project folder:

```json
{
  "defaults": "supabase-stock",
  "allow": []
}
```

- **`publish`**: `true` lets the public badge service grade this repository (see [Publish a public grade](#publish-a-public-grade)). Leave it out and nothing is ever published. **`publishDirs`** does the same for projects in subfolders, and only counts in the config at the top of the repository.
- Each **`allow`** entry has a `rule`, an `object`, and a written `reason`. Allowing RC005 on `public.menu_items` suppresses that rule on the whole table, including future write policies. Leave an intentional public read warning visible to keep those write checks active. RattleCheck reports entries that match no current finding.
- **`defaults`**: rattlecheck assumes Supabase's stock privileges, where new tables and functions in `public` are open to `anon` and `authenticated` until you revoke them. A baseline that revokes those defaults inside a `DO` block is followed when the statement is certain to run and its text can be worked out (string literals, `format()`, `current_user`). If yours builds the revoke some other way, set `"clean"`, or `{ "functions": "clean", "tables": "supabase-stock" }`.
- **`exposedSchemas`**: read from `supabase/config.toml` (`[api] schemas`) by default.
- **`privateColumns`** lists fields that signed-out visitors should never read. For example, `"privateColumns": {"public.directory": ["draft_budget"]}` makes anonymous access to that field a high finding.
- **`authenticatedPrivateColumns`** lists fields that signed-in users should never read on rows visible to them. For example, `"authenticatedPrivateColumns": {"public.profiles": ["email"]}` enables the signed-in directory check for that field.
- **`migrationRoles`**: the roles your migrations run as (default `["postgres"]`). `ALTER DEFAULT PRIVILEGES FOR ROLE` only counts when it names one of them.

## Standards

Every finding is labeled with the controls auditors and agencies already use, so a rattlecheck report can go straight into a security review.

| Rule | CWE | NIST SP 800-53 | CIS Controls v8 |
|---|---|---|---|
| RC001 | CWE-284, CWE-862 | AC-3, AC-6 | 3.3 |
| RC002 | CWE-269, CWE-862 | AC-3, AC-6 | 3.3, 6.8 |
| RC003 | CWE-426 | CM-6, AC-6 | 4.1 |
| RC004 | CWE-279 | AC-6, AU-9 | 8.2 |
| RC005 | CWE-732 | AC-3, AC-6 | 3.3 |
| RC006 | CWE-200 | AC-3, AC-6 | 3.3 |
| RC007 | CWE-200 | AC-3, AC-6 | 3.3 |
| RC101 | CWE-200, CWE-284 | AC-3, AC-6 | 3.3 |

## Built to be trusted

- **Zero runtime dependencies.** Including the MCP server. Every line that runs is in this repository.
- **No telemetry.** rattlecheck never phones home. Static checks work fully offline.
- **Never changes your database.** Fixes are printed for you to review and commit.
- **Checks only what you own.** Live checks require proof of ownership, every time.
- **Shows its coverage.** Every run says how many files, statements, tables, and functions it parsed, and fails loudly if it found migrations but couldn't read them. A clean report from a checker that saw nothing is worse than no report.

## What it doesn't check yet

RattleCheck reads Supabase migrations and, with `--live`, your running project's tables. It does not yet look at views, storage buckets, edge functions, auth settings, or secrets leaked into your website's code. Inside a `DO` block it replays only what is certain to run: statements at the top level of the block, with text it can work out. Anything conditional, looped, or built from data at run time is skipped and counted in the report, which is one more reason to run `--live`.

## RattleCheck Pro (Waitlist)

RattleCheck Pro: auto-fix PRs, multi-repo history, team dashboard. [Join the waitlist](https://github.com/chaseakub/rattlecheck/issues/new?template=pro-waitlist.yml).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
