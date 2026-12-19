# Restore check

A free, open-source tool that tells you whether a PostgreSQL backup file actually restores.

You give it a backup file made with `pg_dump`. It restores that file into a throwaway PostgreSQL server on your own machine, counts what came back (tables, rows, indexes, functions, policies and more), deletes the throwaway server, and tells you whether the backup passed or failed.

**It tests backup files you provide, not a hosting company's built-in backups.** If your database host takes automatic snapshots for you, this tool cannot see or test those. It can test a `pg_dump` file you make yourself, from any PostgreSQL database, including one at a hosting company.

Every report says **"Self-signed, not independently verified."** You ran the check, on a machine you control, so the report is your own evidence, not a third party's.

## What it never does

- **It never connects to your database.** There is no connection string, no "live" mode and no option to point it at a server. If you pass a connection string, it refuses and explains why. Your live database is never touched.
- **It never sends anything anywhere.** No account, no sign-up, no token, no tracking, no telemetry, no update check. Nothing is hosted by anyone for it to talk to. The only network use is optional: with the `docker` target, Docker downloads the `postgres` image if your machine does not have it yet.
- **It never writes a password, URL or row value** into its output or its reports. Reports hold table names, counts and SHA-256 digests only. (Table names do appear in the JSON report; see [Reports](#reports).)
- **It never leaves the throwaway server behind.** The temporary server, its container and volume, and the tool's private copy of your backup are removed when it finishes, when it fails, and when you stop it with Ctrl-C (or SIGTERM or SIGHUP).

## Making a backup safely

New to backups? Start here. A backup you have never restored is only a hope; this tool is how you find out.

### 1. Use the right format

Make a **custom-format** backup with `pg_dump -Fc` (or a directory-format one with `-Fd`). The tool cannot test plain `.sql` files.

```bash
pg_dump -Fc --no-password -h db.example.test -U backup_reader -d app -f app-$(date +%F).dump
```

Use a `pg_dump` whose version is the same as your server's, or newer (`pg_dump --version`).

### 2. Use a read-only role, not your admin account

Create a role that can read everything and change nothing:

```sql
-- PostgreSQL 14 and later:
create role backup_reader login password 'choose-a-long-random-password';
grant pg_read_all_data to backup_reader;
```

On PostgreSQL 13 or older, grant what `pg_dump` needs schema by schema:

```sql
grant usage on schema public to backup_reader;
grant select on all tables in schema public to backup_reader;
grant select on all sequences in schema public to backup_reader;
```

If `pg_dump` stops with **permission denied** for a table or schema, the role is missing one of these grants for it. Add the grant and run `pg_dump` again.

### 3. Watch out for row-level security

If your tables use **row-level security** (RLS), a role that is subject to the policies cannot dump the rows they hide. `pg_dump` then stops with an error mentioning row-level security, rather than writing a backup with rows missing. Give the backup role `BYPASSRLS` (`alter role backup_reader bypassrls;`), or run `pg_dump` as the tables' owner. Never use `--enable-row-security` for a backup: that dumps only the rows the role can see.

### 4. Keep the password out of your command line

Do not put the password in the command or in a URL on the command line: it ends up in your shell history, in process listings, and in shared terminal logs or screen recordings. Instead:

- **Type it at a prompt**, so it is never saved: `read -rs PGPASSWORD && export PGPASSWORD`, type the password and press Enter (nothing appears on screen), run `pg_dump`, then `unset PGPASSWORD`.
- **Or use a `~/.pgpass` file** readable only by you: `touch ~/.pgpass && chmod 600 ~/.pgpass`, then add one line `hostname:port:database:username:password`. PostgreSQL ignores the file unless only you can read it.
- In a scheduled job, set `PGPASSWORD` from the job's secret store, in that job's environment only.

Don't paste a connection string that contains the password into a command, a chat, an issue or a shared document. Most hosted databases need an encrypted connection: if yours does, run `export PGSSLMODE=require` before `pg_dump`.

Host-specific steps: [Supabase](docs/supabase.md) · [Neon](docs/neon.md). These guides are written by the maintainers of this tool; Supabase and Neon have not reviewed or endorsed them or this tool.

### 5. Store the backup carefully

A backup is a full copy of your data. Treat it like the database itself:

- Make it in a private folder: not a shared drive, not a folder that syncs to the cloud, and not inside a Git repository. Run `umask 077` first so new files are readable only by you, or `chmod 600` the file afterwards.
- Check you have room first (`df -h .`): the file, plus the restored copy while the tool runs, which is about the size of your database and can be several times the size of the compressed file.
- Keep it off the database server (a disk or bucket somewhere else).
- Encrypt it if it leaves your machine.
- Never commit it to a Git repository.
- Keep several days of backups, not just the latest.
- Delete copies you no longer need (`rm app.dump`, then empty the trash). `pg_dump` reads every table, so if you can, run it at a quiet time or against a read replica.

### 6. Test it

```bash
kryptlox-restore-check app-2026-12-19.dump
```

Do this regularly, for example after every scheduled backup, and keep the reports.

## Install

You need **Node.js 20 or later**, **`pg_restore`** at least as new as the `pg_dump` that made your backup (the PostgreSQL client package, for example `postgresql-client-17` from apt.postgresql.org on Debian or Ubuntu), and one of:

- **Docker** (the default when it is running): the throwaway server runs in a container with no network; or
- **the PostgreSQL server package** installed locally (`initdb` and `postgres`, for example `postgresql-17` on Debian or Ubuntu).

An older `pg_restore` cannot read a newer backup: the check then stops with `client_too_old` ([ERRORS.md](ERRORS.md)), which says nothing about the backup itself.

This project is not published to any package registry yet. Clone this repository, then:

```bash
npm ci
npm run build
node build/src/cli.js --help
```

Or build the container image yourself, which has its own PostgreSQL inside:

```bash
docker build -t restore-check:17 .
docker run --rm --network none -v "$PWD:/work" restore-check:17 app.dump
```

**The image's PostgreSQL version must be at least your database's.** An image restores backups from its own version or older; a `restore-check:17` image stops with `target_unavailable` on a backup from PostgreSQL 18. Build one image per version you need, giving the matching base image too. For PostgreSQL 18 (the default for new projects on some hosts, such as Neon):

```bash
docker build --build-arg POSTGRES_MAJOR=18 \
  --build-arg POSTGRES_IMAGE=postgres:18-trixie@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579 \
  -t restore-check:18 .
```

For 19, use `POSTGRES_MAJOR=19` and `postgres:19-trixie@sha256:f8f9045d6c44914ba11f543c384de341695e210d2af440c6b82a409de20a80c6`. These digests were current in December 2026; the Dockerfile says how to read a newer one.

From a clone you need no image of your own: `--target docker` (the default when Docker is running) starts a throwaway `postgres:<your backup's version>` container automatically. Your `pg_restore` must still be at least that version.

On Windows, use WSL or Docker Desktop.

## Run it

In the examples below, `kryptlox-restore-check` stands for however you installed it: `node build/src/cli.js` from a clone, or `docker run --rm --network none -v "$PWD:/work" restore-check:18` with the image you built for your database's version (at least that version: see [Install](#install)).

```bash
kryptlox-restore-check app.dump                       # custom format
kryptlox-restore-check app.d                          # directory format
kryptlox-restore-check --target local app.dump        # use the installed PostgreSQL, not Docker
kryptlox-restore-check --format json app.dump         # print the full JSON report
```

Run `kryptlox-restore-check --help` for every option. Each option can also be set as an environment variable `RESTORE_CHECK_<OPTION>`, for example `RESTORE_CHECK_DUMP_FILE=app.dump`.

A passing run prints something like:

```
Restore check PASSED. Self-signed, not independently verified.
  Backup:        custom format, 8478 bytes, sha256 20cc…, from PostgreSQL 16.15
  Restored into: PostgreSQL 17.2 in a throwaway container (postgres:17), no network, removed after the run
  Restore time:  0.4 s
  Restored:      3 table(s), 258 row(s), 4 index(es), 1 function(s)
  Not checked:
    - Your live database was not compared: ...
  This tests backup files you provide, not a hosting company's built-in backups.
  It ran on this machine; nothing was sent anywhere.
```

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Passed: the backup restored. |
| 1 | The backup did not restore (damaged, unreadable, or something in it fails to restore). |
| 3 | The check could not run here (no Docker or PostgreSQL, a limit was reached). |
| 4 | An option is wrong (including a connection string, which is always refused). |
| 5 | The signing key or the previous signed report cannot be used; the check did not run. |
| 128 + n | Stopped by a signal (130 for Ctrl-C, 143 for SIGTERM, 129 for SIGHUP), after cleaning up. |

Every error code, its cause and what to do next is in [ERRORS.md](ERRORS.md).

## What "passed" means, and what it does not

**Passed** means: this exact file (its SHA-256 is in the report) restored completely, in one transaction, into a fresh PostgreSQL server, and the tool counted what it restored.

It does **not** mean:

- that the backup matches your database today: the tool never sees your database;
- that owners and permissions are right: the restore uses `--no-owner --no-acl`;
- that roles exist: if the backup's row-level security policies name roles a fresh server does not have (Supabase's `anon`, `authenticated` and `service_role`, for example), the tool creates them on the throwaway server only, with no login and no privileges, and says so ("created placeholder roles: …");
- that your whole recovery plan works (how long it takes you, where the backup is kept, who can get to it);
- anything about a hosting company's own backups or snapshots.

Each report lists what it did not check under `notExercised`.

## How it keeps your machine and your data safe

A backup is untrusted input: functions inside it run during a restore. So the tool:

- restores into a **throwaway server** that is reachable only through a Unix socket in a private folder. It never listens on a network port (`listen_addresses` is empty);
- with Docker, runs that server in a container with **no network** (`--network none`), no Linux capabilities, a read-only root filesystem, and memory, CPU and process limits;
- restores as a **role that is not a superuser** and cannot bypass row-level security, so a backup cannot run programs (`COPY ... TO PROGRAM`) or read files on your machine. A backup that needs a superuser fails with `restore_needs_superuser` instead;
- restores from a **private copy** of your backup (hashed as it is copied), so the file you gave it is only read;
- removes **row values** (anything quoted, and PostgreSQL's `DETAIL` lines) from every error it reports;
- runs PostgreSQL tools with an empty environment apart from `PATH`, so your passwords and keys in the environment never reach them.

## Reports

`--report PATH` (default `kryptlox-restore-check.json`) writes the JSON report; [schema/report.schema.json](schema/report.schema.json) describes it. It holds table names and row counts. If you publish your CI output (a public repository's logs are public), note that the log and summary show only totals unless you add `--detailed-summary`.

### Signed reports (optional)

If you want a tamper-evident record over time, sign your reports with your own key:

```bash
kryptlox-restore-check keygen --out restore-check-key.pem     # prints the key's fingerprint
export RESTORE_CHECK_KEY="$(cat restore-check-key.pem)"
kryptlox-restore-check app.dump --signing-key-env RESTORE_CHECK_KEY --previous-report last.signed.json
```

Each signed report (`*.signed.json`) links to the previous one, so a missing, edited or re-ordered report shows. Anyone you give the fingerprint to can check a report, or a whole folder of them, offline:

```bash
kryptlox-restore-check verify-report --trust-key sha256:<fingerprint> reports/
```

A signed report is still **self-signed, not independently verified**: it shows the report was not changed after you signed it, and that none are missing from the chain. It does not show that someone else checked your backup.

## GitHub Actions

A workflow that checks a backup file your job already has:

```yaml
jobs:
  restore-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      # ... a step that puts your backup at ./backup.dump ...
      - uses: ./restore-check   # this repository, checked out or vendored; pin a commit
        with:
          backup: backup.dump
```

See [action.yml](action.yml) for the inputs and outputs. The action builds the tool from this repository's lockfile and runs it with `--github`; it sends nothing anywhere. If the runner's `pg_restore` is too old to read your backup (GitHub's `ubuntu-24.04` image has version 16), on a **GitHub-hosted** runner it installs the newest PostgreSQL client from apt.postgresql.org first, with `sudo`, using the repository key that Ubuntu's `postgresql-common` package ships. On a runner you host yourself it only warns, because the install would permanently change that machine: install a new enough client yourself, or set `install-postgres-client: always`. Set `install-postgres-client: never` to stop it everywhere.

## Questions, bugs and contributions

Please open an issue for questions and bug reports. Until 30 June 2027 this project does not accept outside code contributions (pull requests); see [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem privately, see [SECURITY.md](SECURITY.md).

## No warranty

This tool is provided "as is", without warranty or support of any kind, under the Apache License 2.0 (sections 7 and 8). A passing check does not guarantee that you can recover your data. Keep more than one backup, in more than one place.

## Licence

Apache License 2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE) and [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES).
