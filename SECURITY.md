# Security

## Reporting a vulnerability

Please report security problems privately, through this repository's **Security** tab ("Report a vulnerability"), not in a public issue. Include what you found, how to reproduce it with synthetic data, and the version you tested.

**Do not send real data**: no backup of a real database, no password, connection string or real row values, even your own.

## What to expect

This project has one maintainer and no security team.

- A first reply may take **up to a week**. A fix may take longer.
- When a fix is released, you are credited in the release notes if you want to be.
- There is **no bug bounty**. We cannot pay for reports.
- Only the latest release gets security fixes.
- Until 30 June 2027 we do not accept outside code (see CONTRIBUTING.md). If you have a fix, describe it in your private report instead of opening a pull request.

## What the tool is designed to do

- It never connects to your database and sends nothing anywhere. Its only network use is Docker downloading the `postgres` image for the `docker` target. The GitHub Action also downloads the tool's npm dependencies when it builds the tool. When the runner's `pg_restore` is too old to read the backup, it also installs the PostgreSQL client: it uses `sudo`, adds apt.postgresql.org to the runner's apt sources, and installs the `postgresql-client` package. apt checks that package against the repository key shipped in the distribution's `postgresql-common` package; no key is downloaded. This runs only on GitHub-hosted runners unless `install-postgres-client` is set to `always`, and `install-postgres-client: never` turns it off.
- The throwaway server listens on a Unix socket in a private directory only, never on a TCP port. With Docker, its container has no network.
- The backup is restored by a PostgreSQL role that is not a superuser, so code in a backup cannot run programs or read files on the host.
- No password, connection string or row value is written to its output or reports.
- The throwaway server, its container and volume, and the private copy of the backup are removed on every exit, including Ctrl-C, SIGTERM and SIGHUP.

A way to break any of these is a vulnerability; please report it.

## What it does not protect against

- A machine that is already compromised: the tool runs with your permissions. While a check runs, other programs running as your user can reach the throwaway server.
- Reports are **self-signed, not independently verified**: anyone with the signing key can sign a report, and a signature does not show that someone else checked your backup.
- With the `local` target, the throwaway server runs as your user (or as the `postgres` account when started as root), not in a container. Prefer the `docker` target for backups you do not trust.
- Your hosting company's own backup service. This tool tests only backup files you give it.
- Problems in PostgreSQL, Docker or your operating system. Please report those to those projects.
