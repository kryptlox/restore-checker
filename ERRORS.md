# Restore check errors

<!-- Generated from src/errors.ts by `npm run errors-doc`; a test keeps this file equal to it. -->

Every failure prints its code, a one-line cause, the fix, and a link to its heading here.
With `--format json`, a usage error or a refusal prints a JSON object (`kryptlox.restore-check.error.v1`) on stdout instead of the report.

## Exit codes

Stable within a major version.

| Code | Meaning |
| --- | --- |
| `0` | passed: the backup file restored |
| `1` | restore failed: the backup file did not restore |
| `3` | the check could not run here (throwaway server, limits, interrupted) |
| `4` | an option or argument is wrong |
| `5` | the signing key or the previous report cannot be used; the check did not run |

Stopped by SIGINT (Ctrl-C), SIGTERM or SIGHUP, the check removes everything it started and then exits with `128` + the signal number: `130`, `143` or `129`. Its report, if written, carries the code `interrupted`.

`verify-report` has its own: `0` the report or chain verifies, `1` it does not, `4` the file or the options cannot be used.

## Codes

### dump_too_large

Exit code `3` (environment).

**Cause:** The backup is larger than --max-dump-bytes.

**Fix:** Raise --max-dump-bytes. The check copies the backup into its own private folder first, so it needs that much free disk twice over, plus room for the restored database.

### timeout

Exit code `3` (environment).

**Cause:** The whole check ran past --timeout-minutes.

**Fix:** Raise --timeout-minutes, or leave large schemas out with --exclude-schemas.

### interrupted

Exit code `128` + the signal number (`130` for Ctrl-C) from the command line; class environment.

**Cause:** The check was stopped (Ctrl-C, SIGTERM or SIGHUP) before it finished.

**Fix:** Nothing to clean up: the throwaway server, its container and volume, and the private copy of the backup were removed before the check exited. Run it again when you are ready.

### target_unavailable

Exit code `3` (environment).

**Cause:** The local target cannot be used: no PostgreSQL server binaries were found, they are older than the backup, or the check runs as root and there is no postgres account.

**Fix:** Install the PostgreSQL server package for the backup's major version (or point RESTORE_CHECK_PG_BINDIR at its bin directory), run as an unprivileged user, or use --target docker.

### target_start_failed

Exit code `3` (environment).

**Cause:** The throwaway PostgreSQL server did not start.

**Fix:** Check that this machine has free disk and memory (the docker target needs 2 GiB) and that the image or binaries match --postgres-major; the log above has the server's own error.

### target_image_unavailable

Exit code `3` (environment).

**Cause:** The container image for the throwaway server could not be pulled.

**Fix:** Check that Docker is running and can reach the image's registry, and the --postgres-image reference; or omit --postgres-image to use postgres:<major>, or use --target local.

### target_too_old

Exit code `3` (environment).

**Cause:** --postgres-major is older than the PostgreSQL version the backup came from, and a backup restores only into the same or a newer major.

**Fix:** Omit --postgres-major to use the backup's own version, or set it to that version or later.

### client_too_old

Exit code `3` (environment).

**Cause:** This machine's pg_restore is older than the pg_dump that made the backup, so it cannot read the file. That says nothing about the backup itself.

**Fix:** Install the PostgreSQL client for the backup's major version or later (Debian and Ubuntu: the postgresql-client package from apt.postgresql.org; macOS: Homebrew), or point RESTORE_CHECK_PG_BINDIR at its bin directory. The GitHub Action installs a newer client by itself on GitHub-hosted Ubuntu runners.

### dump_unreadable

Exit code `1` (restore failed).

**Cause:** pg_restore could not read the backup file.

**Fix:** Give a pg_dump custom-format file (pg_dump -Fc) or directory (pg_dump -Fd); plain SQL files are not supported (README: making a backup). A truncated or damaged file fails here too: that backup would not restore.

### restore_missing_extension

Exit code `1` (restore failed).

**Cause:** The backup needs a PostgreSQL extension the throwaway server does not have.

**Fix:** Use --target docker with --postgres-image set to an image that includes the extension (for example a postgis image for postgis).

### restore_needs_superuser

Exit code `1` (restore failed).

**Cause:** The backup contains something only a superuser can restore (C functions, event triggers, an untrusted language, server-side file access).

**Fix:** The check restores as an unprivileged role on purpose: code in a backup runs during the restore. Remove the object from the database, or leave its schema out with --exclude-schemas; your own restore would need a superuser too.

### restore_missing_role

Exit code `1` (restore failed).

**Cause:** The backup refers to a database role that does not exist in a fresh server.

**Fix:** Find the object that names the role (the detail names the role) and make it not depend on it, for example a policy TO that role; a restore into a new server would fail the same way.

### restore_failed

Exit code `1` (restore failed).

**Cause:** pg_restore stopped with an error, so this backup does not restore as it is.

**Fix:** Read the pg_restore error in the detail; reproduce it locally with pg_restore --exit-on-error --single-transaction --no-owner --no-acl into an empty database.

### restore_check_error

Exit code `3` (environment).

**Cause:** The check stopped on an unexpected error of its own.

**Fix:** Rerun once; if it happens again, open an issue with the detail line (it never contains data).

### usage

Exit code `4` (usage).

**Cause:** An option or argument is wrong.

**Fix:** Correct the option named in the message; --help lists every option.

### signing_refused

Exit code `5` (signing).

**Cause:** The signing key or the previous report cannot be used, so the check did not run.

**Fix:** Correct what the message names: the key variable (from keygen) or the --previous-report file. Nothing was written.

### internal

Exit code `3` (environment).

**Cause:** The check could not run: an unexpected error, for example the report file could not be written.

**Fix:** Check that the report paths are writable and the disk has space, then rerun.
