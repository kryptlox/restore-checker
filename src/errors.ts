/**
 * Every way the restore check can stop short of "passed", with what to do next. Each entry gives a
 * one-line cause, the fix, and the exit class, which sets the exit code. ERRORS.md is generated from
 * this list (a test keeps the two equal), so every docs link has its heading.
 *
 * Exit codes are stable: a code's class does not change within a major version.
 *   0  passed
 *   1  restore failed: the backup file itself did not restore
 *   3  environment: the check could not run here (throwaway server, limits, interrupted)
 *   4  usage: an option or argument is wrong
 *   5  signing: the signing key or the previous report cannot be used
 */

export const EXIT = { passed: 0, restore_failed: 1, environment: 3, usage: 4, signing: 5 } as const
export type ExitClass = Exclude<keyof typeof EXIT, "passed">

export type ErrorEntry = { exit: ExitClass; cause: string; fix: string }

/** Where the docs are: ERRORS.md beside this tool's README, one heading per code. */
export const ERRORS_DOC = "ERRORS.md"

export const ERRORS = {
  // The backup file.
  dump_too_large: {
    exit: "environment",
    cause: "The backup is larger than --max-dump-bytes.",
    fix: "Raise --max-dump-bytes. The check copies the backup into its own private folder first, so it needs that much free disk twice over, plus room for the restored database.",
  },
  timeout: {
    exit: "environment",
    cause: "The whole check ran past --timeout-minutes.",
    fix: "Raise --timeout-minutes, or leave large schemas out with --exclude-schemas.",
  },
  interrupted: {
    exit: "environment",
    cause: "The check was stopped (Ctrl-C, SIGTERM or SIGHUP) before it finished.",
    fix: "Nothing to clean up: the throwaway server, its container and volume, and the private copy of the backup were removed before the check exited. Run it again when you are ready.",
  },
  // The throwaway server.
  target_unavailable: {
    exit: "environment",
    cause: "The local target cannot be used: no PostgreSQL server binaries were found, they are older than the backup, or the check runs as root and there is no postgres account.",
    fix: "Install the PostgreSQL server package for the backup's major version (or point RESTORE_CHECK_PG_BINDIR at its bin directory), run as an unprivileged user, or use --target docker.",
  },
  target_start_failed: {
    exit: "environment",
    cause: "The throwaway PostgreSQL server did not start.",
    fix: "Check that this machine has free disk and memory (the docker target needs 2 GiB) and that the image or binaries match --postgres-major; the log above has the server's own error.",
  },
  target_image_unavailable: {
    exit: "environment",
    cause: "The container image for the throwaway server could not be pulled.",
    fix: "Check that Docker is running and can reach the image's registry, and the --postgres-image reference; or omit --postgres-image to use postgres:<major>, or use --target local.",
  },
  target_too_old: {
    exit: "environment",
    cause: "--postgres-major is older than the PostgreSQL version the backup came from, and a backup restores only into the same or a newer major.",
    fix: "Omit --postgres-major to use the backup's own version, or set it to that version or later.",
  },
  client_too_old: {
    exit: "environment",
    cause: "This machine's pg_restore is older than the pg_dump that made the backup, so it cannot read the file. That says nothing about the backup itself.",
    fix: "Install the PostgreSQL client for the backup's major version or later (Debian and Ubuntu: the postgresql-client package from apt.postgresql.org; macOS: Homebrew), or point RESTORE_CHECK_PG_BINDIR at its bin directory. The GitHub Action installs a newer client by itself on GitHub-hosted Ubuntu runners.",
  },
  // The restore itself: these are findings about your backup file.
  dump_unreadable: {
    exit: "restore_failed",
    cause: "pg_restore could not read the backup file.",
    fix: "Give a pg_dump custom-format file (pg_dump -Fc) or directory (pg_dump -Fd); plain SQL files are not supported (README: making a backup). A truncated or damaged file fails here too: that backup would not restore.",
  },
  restore_missing_extension: {
    exit: "restore_failed",
    cause: "The backup needs a PostgreSQL extension the throwaway server does not have.",
    fix: "Use --target docker with --postgres-image set to an image that includes the extension (for example a postgis image for postgis).",
  },
  restore_needs_superuser: {
    exit: "restore_failed",
    cause: "The backup contains something only a superuser can restore (C functions, event triggers, an untrusted language, server-side file access).",
    fix: "The check restores as an unprivileged role on purpose: code in a backup runs during the restore. Remove the object from the database, or leave its schema out with --exclude-schemas; your own restore would need a superuser too.",
  },
  restore_missing_role: {
    exit: "restore_failed",
    cause: "The backup refers to a database role that does not exist in a fresh server.",
    fix: "Find the object that names the role (the detail names the role) and make it not depend on it, for example a policy TO that role; a restore into a new server would fail the same way.",
  },
  restore_failed: {
    exit: "restore_failed",
    cause: "pg_restore stopped with an error, so this backup does not restore as it is.",
    fix: "Read the pg_restore error in the detail; reproduce it locally with pg_restore --exit-on-error --single-transaction --no-owner --no-acl into an empty database.",
  },
  // The check itself.
  restore_check_error: {
    exit: "environment",
    cause: "The check stopped on an unexpected error of its own.",
    fix: "Rerun once; if it happens again, open an issue with the detail line (it never contains data).",
  },
  // Not failures of a run: the run did not start.
  usage: {
    exit: "usage",
    cause: "An option or argument is wrong.",
    fix: "Correct the option named in the message; --help lists every option.",
  },
  signing_refused: {
    exit: "signing",
    cause: "The signing key or the previous report cannot be used, so the check did not run.",
    fix: "Correct what the message names: the key variable (from keygen) or the --previous-report file. Nothing was written.",
  },
  internal: {
    exit: "environment",
    cause: "The check could not run: an unexpected error, for example the report file could not be written.",
    fix: "Check that the report paths are writable and the disk has space, then rerun.",
  },
} as const satisfies Record<string, ErrorEntry>

export type ErrorCode = keyof typeof ERRORS
/** The codes a run's report can carry in failure.code. */
export type FailureCode = Exclude<ErrorCode, "usage" | "signing_refused" | "internal">

export function isErrorCode(code: string): code is ErrorCode {
  return Object.hasOwn(ERRORS, code)
}

export function docsUrl(code: string): string {
  return `${ERRORS_DOC}#${isErrorCode(code) ? code : "restore_check_error"}`
}

/** The exit code for a report's failure code; an unknown code is an environment problem. */
export function exitCodeFor(code: string | null | undefined): number {
  if (!code) return EXIT.passed
  return EXIT[isErrorCode(code) ? ERRORS[code].exit : "environment"]
}

/** The two lines every failure prints after its own detail. */
export function nextStep(code: string): { fix: string; docs: string } {
  const entry = isErrorCode(code) ? ERRORS[code] : ERRORS.restore_check_error
  return { fix: entry.fix, docs: docsUrl(code) }
}

/** A refusal or usage error as JSON, for --format json: what a script reads instead of the report. */
export function errorJson(code: "usage" | "signing_refused" | "internal", message: string): string {
  const entry = ERRORS[code]
  return JSON.stringify({ format: "kryptlox.restore-check.error.v1", ok: false, exitCode: EXIT[entry.exit], code, message, cause: entry.cause, fix: entry.fix, docs: docsUrl(code) }, null, 2) + "\n"
}

const EXIT_TEXT: Record<keyof typeof EXIT, string> = {
  passed: "passed: the backup file restored",
  restore_failed: "restore failed: the backup file did not restore",
  environment: "the check could not run here (throwaway server, limits, interrupted)",
  usage: "an option or argument is wrong",
  signing: "the signing key or the previous report cannot be used; the check did not run",
}

/** ERRORS.md, generated from ERRORS. */
export function renderErrorsDoc(): string {
  const lines = [
    "# Restore check errors",
    "",
    "<!-- Generated from src/errors.ts by `npm run errors-doc`; a test keeps this file equal to it. -->",
    "",
    "Every failure prints its code, a one-line cause, the fix, and a link to its heading here.",
    "With `--format json`, a usage error or a refusal prints a JSON object (`kryptlox.restore-check.error.v1`) on stdout instead of the report.",
    "",
    "## Exit codes",
    "",
    "Stable within a major version.",
    "",
    "| Code | Meaning |",
    "| --- | --- |",
    ...(Object.keys(EXIT) as Array<keyof typeof EXIT>).map((k) => `| \`${EXIT[k]}\` | ${EXIT_TEXT[k]} |`),
    "",
    "Stopped by SIGINT (Ctrl-C), SIGTERM or SIGHUP, the check removes everything it started and then exits with `128` + the signal number: `130`, `143` or `129`. Its report, if written, carries the code `interrupted`.",
    "",
    "`verify-report` has its own: `0` the report or chain verifies, `1` it does not, `4` the file or the options cannot be used.",
    "",
    "## Codes",
    "",
  ]
  for (const [code, entry] of Object.entries(ERRORS) as Array<[ErrorCode, ErrorEntry]>) {
    const exit = code === "interrupted" ? "Exit code `128` + the signal number (`130` for Ctrl-C) from the command line; class environment." : `Exit code \`${EXIT[entry.exit]}\` (${entry.exit.replace("_", " ")}).`
    lines.push(`### ${code}`, "", exit, "", `**Cause:** ${entry.cause}`, "", `**Fix:** ${entry.fix}`, "")
  }
  return lines.join("\n")
}
