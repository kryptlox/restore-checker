#!/usr/bin/env node
/**
 * `kryptlox-restore-check`: restores a PostgreSQL backup file you provide into a throwaway server
 * on this machine, counts what was restored, and reports. It tests backup files you provide, not a
 * hosting company's built-in backups. It never connects to your database, and nothing is sent
 * anywhere: no account, no token, no telemetry, no update check.
 *
 * Every option can also be set as an environment variable RESTORE_CHECK_<OPTION> (upper case,
 * hyphens as underscores), which is easier in CI configuration. A flag wins over the variable.
 *
 * `kryptlox-restore-check verify-report <file|folder>` checks signed reports offline
 * (verify-report.ts). `kryptlox-restore-check keygen` makes the Ed25519 key that signs reports.
 *
 * Exit codes (errors.ts EXIT): 0 passed; 1 the backup did not restore; 3 the check could not run
 * here (the throwaway server, a limit); 4 an option is wrong; 5 the signing key or the previous
 * report cannot be used (the check did not run). Stopped by SIGINT, SIGTERM or SIGHUP: everything
 * is cleaned up first, then the exit code is 128 + the signal number (130 for Ctrl-C).
 */
import { realpathSync } from "node:fs"
import { appendFile, writeFile } from "node:fs/promises"
import os from "node:os"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { parseArgs } from "node:util"
import { isFingerprint } from "./verify-signed.js"
import { parseDuration, VERIFY_USAGE, verifyReportFile } from "./verify-report.js"
import {
  EXIT_SIGNING,
  publicLocation,
  evidenceFileName,
  generateSigningKey,
  planChain,
  renderSignedHtml,
  RUN_FIELDS_OMITTABLE,
  signedReportPath,
  signedRunInfo,
  signReport,
  SigningRefusal,
  takeSigningKey,
  toolDigest,
  writePrivateKeyFile,
  type OmittableRunField,
  type SigningKey,
} from "./signing.js"
import { CONNECTION_REFUSAL, interruptAll, interrupted, looksLikeConnectionString, REPORT_LABEL, renderSummary, renderText, runRestoreCheck, SCOPE_NOTE, type RestoreCheckReport, type TargetKind } from "./core.js"
import { docsUrl, errorJson, ERRORS_DOC, EXIT, exitCodeFor, nextStep } from "./errors.js"

export const VERSION = "0.1.0"

export const USAGE = `Usage: kryptlox-restore-check [options] <backup>
       kryptlox-restore-check keygen (--out PATH | --stdout)            (see keygen --help)
       kryptlox-restore-check verify-report <signed report|folder>      (see verify-report --help)

Restores a PostgreSQL backup file into a throwaway PostgreSQL server on this machine, counts what
was restored, removes the server, and reports. ${SCOPE_NOTE}
It never connects to your database, and nothing is sent anywhere.

Backup:
  <backup>                  A pg_dump backup: custom format (pg_dump -Fc), directory (pg_dump -Fd)
                            or tar (pg_dump -Ft). Also --dump-file PATH. Plain SQL is not supported.
                            See the README, "Making a backup safely".
  --exclude-schemas LIST    Schemas to leave out of the counts, separated by commas or spaces.

Throwaway server:
  --target auto|local|docker  local: installed server binaries; docker: a container with no
                            network (default auto: docker when available).
  --postgres-major N        Major version of the throwaway server (default: the backup's).
  --postgres-image REF      docker target: image (default postgres:<major>).

Limits:
  --max-dump-bytes N        Refuse a larger backup (default 5 GiB).
  --timeout-minutes N       Hard limit for the whole check (default 30).

Output:
  --report PATH             JSON report (default kryptlox-restore-check.json).
  --summary-markdown PATH   Also write a Markdown summary.
  --format text|json        What to print on stdout (default text; json prints the full report).
  --github                  Also write GitHub Actions outputs, job summary and annotations.
  --detailed-summary        Show table names and per-table counts in the log and summary.
                            Off by default: a public repository's CI output is public. The JSON
                            report always has them.
  --help, --version

Signed reports (optional). Every report is "${REPORT_LABEL}":
  --signing-key-env NAME    Variable holding your Ed25519 private key (PEM, from keygen), e.g. a CI
                            secret. Read once and removed from the environment before the check,
                            so no program the check starts inherits it.
                            Writes <report>.signed.json beside the report.
  --previous-report PATH    The previous run's .signed.json: this report continues its chain. Without
                            it, this run starts a new chain (listed as a restart by verify-report).
  --rotate-from-env NAME    Key rotation, old key still available: the old key cosigns this report.
  --previous-trust-key FP   Key rotation, old key gone: the old key's sha256:<fingerprint>. The
                            verifier lists the hand-over as a rotation to explain.
  --omit-run-fields LIST    Leave these CI details out of the signed report: ${RUN_FIELDS_OMITTABLE.join(", ")}.
  --report-html PATH        Also write an HTML page with the signed report embedded.

Every option can also be set as RESTORE_CHECK_<OPTION>, e.g. RESTORE_CHECK_DUMP_FILE=backup.dump.
Exit codes: 0 passed, 1 the backup did not restore, 3 the check could not run here,
            4 an option is wrong, 5 the signing key or previous report cannot be used,
            128 + signal number when stopped (everything is cleaned up first).
            Each error's cause and fix: ${ERRORS_DOC}
`

export const KEYGEN_USAGE = `Usage: kryptlox-restore-check keygen --out PATH
       kryptlox-restore-check keygen --stdout

Makes an Ed25519 key for signing restore-check reports.
  --out PATH   Write the private key (PKCS#8 PEM) to a new file, mode 0600. Never overwrites.
               The public key and its fingerprint are printed.
  --stdout     Print only the private key on stdout (e.g. to pipe into your CI's secret store);
               the public key and fingerprint go to stderr.

Keep the private key secret (a CI secret, for example). Give the fingerprint to whoever checks
your reports, out of band: it is what they pass to verify-report --trust-key. Signed reports are
${REPORT_LABEL.toLowerCase()}
`

export type CliOptions = {
  dumpFile: string
  excludeSchemas: string[]
  target: TargetKind
  postgresMajor: number | undefined
  postgresImage: string | undefined
  maxDumpBytes: number
  timeoutMinutes: number
  report: string
  summaryMarkdown: string | null
  format: "text" | "json"
  github: boolean
  detailedSummary: boolean
  signingKeyEnv: string | null
  previousReport: string | null
  rotateFromEnv: string | null
  previousTrustKey: string | null
  omitRunFields: OmittableRunField[]
  reportHtml: string | null
}

export class UsageError extends Error {}

/** --format json as given, read before the options parse: a usage error is JSON too when asked. */
function wantsJson(argv: string[]): boolean {
  const i = argv.lastIndexOf("--format")
  const eq = argv.filter((a) => a.startsWith("--format=")).pop()
  return eq !== undefined && argv.lastIndexOf(eq) > i ? eq === "--format=json" : i >= 0 && argv[i + 1] === "json"
}

const STRING_OPTIONS = [
  "dump-file", "exclude-schemas", "target", "postgres-major", "postgres-image",
  "max-dump-bytes", "timeout-minutes", "report", "summary-markdown", "format",
  "signing-key-env", "previous-report", "rotate-from-env", "previous-trust-key", "omit-run-fields", "report-html",
] as const
const BOOLEAN_OPTIONS = ["github", "detailed-summary", "help", "version"] as const

/**
 * Options that would point the check at a database. There is no such mode: each is refused with the
 * same clear message, before anything else, and its value is never printed.
 */
const CONNECTION_FLAGS = ["database-url", "database-url-env", "dsn", "url", "connection-string", "conninfo", "host", "dbname", "db", "source", "source-url"] as const
const CONNECTION_VARIABLES = ["RESTORE_CHECK_DATABASE_URL", "RESTORE_CHECK_DATABASE_URL_ENV", "RESTORE_CHECK_SOURCE_URL", "RESTORE_CHECK_DSN"] as const

/** A connection option or connection string among the arguments, named without its value; or null. */
export function connectionAttempt(argv: readonly string[], env: NodeJS.ProcessEnv): string | null {
  for (const arg of argv) {
    if (arg === "--") break
    const flag = /^--([a-z-]+)(?:=|$)/.exec(arg)?.[1]
    if (flag && (CONNECTION_FLAGS as readonly string[]).includes(flag)) return `--${flag}`
    if (!arg.startsWith("-") && looksLikeConnectionString(arg)) return "a connection string"
    const inline = /^--[a-z-]+=(.*)$/s.exec(arg)?.[1]
    if (inline !== undefined && looksLikeConnectionString(inline)) return "a connection string"
  }
  for (const name of CONNECTION_VARIABLES) if (env[name]?.trim()) return name
  const fromEnv = env.RESTORE_CHECK_DUMP_FILE?.trim()
  if (fromEnv && looksLikeConnectionString(fromEnv)) return "a connection string in RESTORE_CHECK_DUMP_FILE"
  return null
}

/** Flags first, then RESTORE_CHECK_* variables, then the default. */
export function parseCli(argv: string[], env: NodeJS.ProcessEnv, cwd = process.cwd()): CliOptions | "help" | "version" {
  const attempt = connectionAttempt(argv, env)
  if (attempt) throw new UsageError(`${attempt} was given. ${CONNECTION_REFUSAL}`)
  let parsed: ReturnType<typeof parseArgs>
  try {
    parsed = parseArgs({
      args: argv,
      options: {
        ...Object.fromEntries(STRING_OPTIONS.map((name) => [name, { type: "string" as const }])),
        ...Object.fromEntries(BOOLEAN_OPTIONS.map((name) => [name, { type: "boolean" as const }])),
      },
      allowPositionals: true,
      strict: true,
    })
  } catch (error) {
    throw new UsageError((error as Error).message)
  }
  const values = parsed.values as Record<string, string | boolean | undefined>
  if (values.help) return "help"
  if (values.version) return "version"
  const get = (name: string): string => {
    const flag = values[name]
    if (typeof flag === "string") return flag.trim()
    if (flag === true) return "true"
    return (env[`RESTORE_CHECK_${name.toUpperCase().replace(/-/g, "_")}`] ?? "").trim()
  }
  const whole = (name: string, fallback: number, min: number, max: number) => {
    const raw = get(name)
    if (!raw) return fallback
    if (!/^\d+$/.test(raw) || Number(raw) < min || Number(raw) > max) throw new UsageError(`--${name} must be a whole number from ${min} to ${max}.`)
    return Number(raw)
  }
  const bool = (name: string) => {
    const raw = get(name).toLowerCase()
    if (!raw || raw === "false") return false
    if (raw === "true") return true
    throw new UsageError(`--${name} must be true or false.`)
  }
  const oneOf = <T extends string>(name: string, allowed: readonly T[], fallback: T): T => {
    const raw = get(name) || fallback
    if (!(allowed as readonly string[]).includes(raw)) throw new UsageError(`--${name} must be one of ${allowed.join(", ")}.`)
    return raw as T
  }

  if (parsed.positionals.length > 1) throw new UsageError("Give one backup file or folder.")
  if (parsed.positionals.length === 1 && typeof values["dump-file"] === "string") throw new UsageError("Give the backup once: as the argument or as --dump-file, not both.")
  const dumpFile = parsed.positionals[0]?.trim() || get("dump-file")
  if (!dumpFile) throw new UsageError("No backup was given. Pass the path of a pg_dump backup file or folder (README: making a backup safely).")
  const excludeSchemas = get("exclude-schemas").split(/[\s,]+/).filter(Boolean)
  for (const schema of excludeSchemas) {
    if (!/^[A-Za-z_][A-Za-z0-9_$]{0,62}$/.test(schema)) throw new UsageError(`--exclude-schemas: "${schema}" is not a plain schema name.`)
  }
  const major = get("postgres-major")
  if (major && !/^(1[0-9]|2[0-9])$/.test(major)) throw new UsageError("--postgres-major must be a PostgreSQL major version such as 16 or 17.")
  const image = get("postgres-image")
  if (image && !/^[a-z0-9][a-z0-9._\-/:@]{0,254}$/i.test(image)) throw new UsageError("--postgres-image is not an image reference.")
  const target = oneOf("target", ["auto", "local", "docker"] as const, "auto")
  if (target === "local" && image) throw new UsageError("--postgres-image applies to the docker target only.")
  const summary = get("summary-markdown")
  const envName = (name: string) => {
    const value = get(name)
    if (value && !/^[A-Za-z_][A-Za-z0-9_]*$/.test(value)) throw new UsageError(`--${name} must be an environment variable name.`)
    return value || null
  }
  const signingKeyEnv = envName("signing-key-env")
  const rotateFromEnv = envName("rotate-from-env")
  const previousTrustKey = get("previous-trust-key") || null
  if (previousTrustKey && !isFingerprint(previousTrustKey)) throw new UsageError("--previous-trust-key must be a key fingerprint, sha256:<64 hex digits>.")
  const omitRunFields = get("omit-run-fields").split(/[\s,]+/).filter(Boolean)
  for (const field of omitRunFields) {
    if (!(RUN_FIELDS_OMITTABLE as readonly string[]).includes(field)) throw new UsageError(`--omit-run-fields: "${field}" is not one of ${RUN_FIELDS_OMITTABLE.join(", ")}.`)
  }
  const previousReport = get("previous-report")
  const reportHtml = get("report-html")
  return {
    dumpFile: path.resolve(cwd, dumpFile),
    excludeSchemas,
    target,
    postgresMajor: major ? Number(major) : undefined,
    postgresImage: image || undefined,
    maxDumpBytes: whole("max-dump-bytes", 5 * 1024 ** 3, 1024, 1024 ** 4),
    timeoutMinutes: whole("timeout-minutes", 30, 1, 360),
    report: path.resolve(cwd, get("report") || "kryptlox-restore-check.json"),
    summaryMarkdown: summary ? path.resolve(cwd, summary) : null,
    format: oneOf("format", ["text", "json"] as const, "text"),
    github: bool("github"),
    detailedSummary: bool("detailed-summary"),
    signingKeyEnv,
    previousReport: previousReport ? path.resolve(cwd, previousReport) : null,
    rotateFromEnv,
    previousTrustKey,
    omitRunFields: omitRunFields as OmittableRunField[],
    reportHtml: reportHtml ? path.resolve(cwd, reportHtml) : null,
  }
}

/**
 * --omit-run-fields also leaves those details out of the report's context, which the signed report
 * embeds. The run URL names the repository, the run ID and, for Buildkite and Jenkins, the pipeline
 * or job: leaving out any of those removes it.
 */
export function omitFromContext(context: RestoreCheckReport["context"], omit: readonly OmittableRunField[]): RestoreCheckReport["context"] {
  return {
    repository: omit.includes("repository") ? null : context.repository,
    commit: omit.includes("commit") ? null : context.commit,
    runUrl: omit.includes("repository") || omit.includes("runId") || omit.includes("workflow") ? null : context.runUrl,
  }
}

/** Where the run happened, for the report: whatever CI's own variables say, or nothing. Never a credential (publicLocation). */
export function runContext(env: NodeJS.ProcessEnv): RestoreCheckReport["context"] {
  const found = ciContext(env)
  return { repository: publicLocation(found.repository), commit: found.commit, runUrl: publicLocation(found.runUrl) }
}

function ciContext(env: NodeJS.ProcessEnv): RestoreCheckReport["context"] {
  if (env.GITHUB_ACTIONS === "true") {
    // GitHub always sets GITHUB_SERVER_URL; without it there is no run URL (no host is assumed).
    const server = env.GITHUB_SERVER_URL
    return {
      repository: env.GITHUB_REPOSITORY || null,
      commit: env.GITHUB_SHA || null,
      runUrl: server && env.GITHUB_REPOSITORY && env.GITHUB_RUN_ID ? `${server}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}` : null,
    }
  }
  if (env.GITLAB_CI === "true") return { repository: env.CI_PROJECT_PATH || null, commit: env.CI_COMMIT_SHA || null, runUrl: env.CI_JOB_URL || null }
  if (env.BUILDKITE === "true") return { repository: env.BUILDKITE_REPO || null, commit: env.BUILDKITE_COMMIT || null, runUrl: env.BUILDKITE_BUILD_URL || null }
  if (env.JENKINS_URL) return { repository: env.GIT_URL || null, commit: env.GIT_COMMIT || null, runUrl: env.BUILD_URL || null }
  if (env.CIRCLECI === "true") return { repository: env.CIRCLE_PROJECT_REPONAME || null, commit: env.CIRCLE_SHA1 || null, runUrl: env.CIRCLE_BUILD_URL || null }
  return { repository: null, commit: null, runUrl: null }
}

const oneLine = (text: string) => text.replace(/[\r\n]+/g, " ")

type SignedOutputs = { path: string; name: string; sequence: number; fingerprint: string; chainStart: boolean }

async function writeGithub(env: NodeJS.ProcessEnv, report: RestoreCheckReport, options: CliOptions, signed: SignedOutputs | null, out: (text: string) => void): Promise<void> {
  const render = { detailed: options.detailedSummary }
  if (env.GITHUB_STEP_SUMMARY) await appendFile(env.GITHUB_STEP_SUMMARY, renderSummary(report, render))
  if (env.GITHUB_OUTPUT) {
    const outputs: Record<string, string> = {
      ok: String(report.result === "passed"),
      result: report.result,
      label: report.label,
      "error-code": report.failure?.code ?? "",
      "error-docs": report.failure ? docsUrl(report.failure.code) : "",
      "report-path": options.report,
      tables: String(report.tables.length),
      "backup-sha256": report.backup?.sha256 ?? "",
      "duration-seconds": String(report.durationSeconds),
      "signed-report-path": signed?.path ?? "",
      "signed-report-name": signed?.name ?? "",
      "chain-sequence": signed ? String(signed.sequence) : "",
      "signer-fingerprint": signed?.fingerprint ?? "",
    }
    await appendFile(env.GITHUB_OUTPUT, Object.entries(outputs).map(([key, value]) => `${key}=${oneLine(value)}`).join("\n") + "\n")
  }
  for (const warning of report.warnings) out(`::warning title=Restore check::${oneLine(warning)}\n`)
  if (report.failure) {
    const next = nextStep(report.failure.code)
    out(`::error title=Restore check::${report.failure.code}: ${oneLine(report.failure.detail)} Next: ${oneLine(next.fix)} ${next.docs}\n`)
  }
}

export async function runCli(argv: string[], env: NodeJS.ProcessEnv = process.env, io: { out?: (text: string) => void; err?: (text: string) => void } = {}): Promise<number> {
  const out = io.out ?? ((text: string) => void process.stdout.write(text))
  const err = io.err ?? ((text: string) => void process.stderr.write(text))
  if (argv[0] === "verify-report") return runVerifyReport(argv.slice(1), out, err)
  if (argv[0] === "keygen") return runKeygen(argv.slice(1), out, err)
  let options: CliOptions
  try {
    const parsed = parseCli(argv, env)
    if (parsed === "help") {
      out(USAGE)
      return 0
    }
    if (parsed === "version") {
      out(`kryptlox-restore-check ${VERSION}\n`)
      return 0
    }
    options = parsed
  } catch (error) {
    const message = (error as Error).message
    err(`kryptlox-restore-check: ${message}\n\nRun kryptlox-restore-check --help for every option.\n`)
    if (wantsJson(argv)) out(errorJson("usage", message))
    return EXIT.usage
  }
  // Signing: the key and the previous report are checked before the check runs, and any problem
  // refuses the run with exit 5. The key variables are deleted from the environment here, before any
  // child process starts, so none inherits them.
  let signing: Awaited<ReturnType<typeof prepareSigning>> = null
  try {
    signing = await prepareSigning(options, env)
  } catch (error) {
    if (!(error instanceof SigningRefusal)) throw error
    err(`kryptlox-restore-check: ${error.message} The check did not run.\n`)
    if (options.format === "json") out(errorJson("signing_refused", error.message))
    return EXIT_SIGNING
  }
  err(`kryptlox-restore-check: ${SCOPE_NOTE}\n`)
  const report = await runRestoreCheck({
    dumpPath: options.dumpFile,
    excludeSchemas: options.excludeSchemas,
    target: options.target,
    postgresImage: options.postgresImage,
    postgresMajor: options.postgresMajor,
    maxDumpBytes: options.maxDumpBytes,
    timeoutMs: options.timeoutMinutes * 60_000,
    tempRoot: env.RUNNER_TEMP || os.tmpdir(),
    context: omitFromContext(runContext(env), options.omitRunFields),
    env,
    log: (line) => err(`kryptlox-restore-check: ${line}\n`),
  })
  await writeFile(options.report, JSON.stringify(report, null, 2) + "\n", { mode: 0o644 })
  if (options.summaryMarkdown) await writeFile(options.summaryMarkdown, renderSummary(report, { detailed: options.detailedSummary }), { mode: 0o644 })
  let signed: SignedOutputs | null = null
  if (signing) {
    const envelope = signReport(report, signedRunInfo(env, VERSION, toolDigest(), options.omitRunFields), signing.chain, signing.key, signing.rotateFrom)
    const file = signedReportPath(options.report)
    await writeFile(file, JSON.stringify(envelope, null, 2) + "\n", { mode: 0o644 })
    if (options.reportHtml) await writeFile(options.reportHtml, renderSignedHtml(envelope), { mode: 0o644 })
    signed = { path: file, name: evidenceFileName(envelope), sequence: envelope.chain.sequence, fingerprint: envelope.signer.fingerprint, chainStart: envelope.chain.chainStart }
  }
  if (options.github) await writeGithub(env, report, options, signed, out)
  out(options.format === "json" ? JSON.stringify(report, null, 2) + "\n" : renderText(report, { detailed: options.detailedSummary }))
  if (signed && options.format !== "json") {
    out(`Signed report: ${signed.path} (sequence ${signed.sequence}${signed.chainStart ? ", chain start" : ""}, key ${signed.fingerprint}). ${REPORT_LABEL}\n`)
  }
  if (report.failure && options.format === "json") {
    const next = nextStep(report.failure.code)
    err(`kryptlox-restore-check: ${report.failure.code}. Next: ${next.fix} Docs: ${next.docs}\n`)
  }
  return exitCodeFor(report.failure?.code)
}

async function prepareSigning(options: CliOptions, env: NodeJS.ProcessEnv) {
  const { signingKeyEnv, rotateFromEnv, previousTrustKey, previousReport } = options
  if (!signingKeyEnv) {
    // Drop a rotation key nobody asked to use, so it cannot reach a child process either.
    if (rotateFromEnv) takeOptionalKey(env, rotateFromEnv)
    if (previousReport || rotateFromEnv || previousTrustKey || options.reportHtml) {
      throw new SigningRefusal("--previous-report, --rotate-from-env, --previous-trust-key and --report-html need --signing-key-env.")
    }
    return null
  }
  if (rotateFromEnv && previousTrustKey) {
    takeOptionalKey(env, signingKeyEnv)
    takeOptionalKey(env, rotateFromEnv)
    throw new SigningRefusal("Use --rotate-from-env (old key available) or --previous-trust-key (old key gone), not both.")
  }
  if (rotateFromEnv === signingKeyEnv) {
    takeOptionalKey(env, signingKeyEnv)
    throw new SigningRefusal("--rotate-from-env must name a different variable from --signing-key-env.")
  }
  // Both variables are read and removed before either can refuse the run.
  let key: SigningKey | null = null
  let rotateFrom: SigningKey | null = null
  let refusal: unknown = null
  try {
    key = takeSigningKey(env, signingKeyEnv, "--signing-key-env")
  } catch (error) {
    refusal = error
  }
  if (rotateFromEnv) {
    try {
      rotateFrom = takeSigningKey(env, rotateFromEnv, "--rotate-from-env")
    } catch (error) {
      refusal ??= error
    }
  }
  if (refusal || !key) throw refusal
  const plan = await planChain({ previousReport, signing: key, rotateFrom, previousTrustKey })
  return { key, rotateFrom, chain: plan.chain }
}

function takeOptionalKey(env: NodeJS.ProcessEnv, name: string): void {
  delete env[name]
  delete process.env[name]
}

async function runKeygen(argv: string[], out: (text: string) => void, err: (text: string) => void): Promise<number> {
  let parsed: ReturnType<typeof parseArgs<{ options: { out: { type: "string" }; stdout: { type: "boolean" }; help: { type: "boolean" } }; strict: true }>>
  try {
    parsed = parseArgs({ args: argv, options: { out: { type: "string" }, stdout: { type: "boolean" }, help: { type: "boolean" } }, strict: true })
  } catch {
    err(KEYGEN_USAGE)
    return 4
  }
  if (parsed.values.help) {
    out(KEYGEN_USAGE)
    return 0
  }
  const file = parsed.values.out
  if (!!file === !!parsed.values.stdout) {
    err(KEYGEN_USAGE)
    return 4
  }
  const key = generateSigningKey()
  const describe = `Public key:\n${key.publicKeyPem}Fingerprint: ${key.fingerprint}\n`
  if (parsed.values.stdout) {
    out(key.privateKeyPem)
    err(describe)
    return 0
  }
  try {
    await writePrivateKeyFile(path.resolve(file!), key.privateKeyPem)
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    err(`kryptlox-restore-check: ${code === "EEXIST" ? "the file already exists; keygen never overwrites a key." : "the key file could not be written."}\n`)
    return 4
  }
  out(`Private key written to ${path.resolve(file!)} (mode 0600). Keep it secret, for example in a CI secret, and delete this file.\n${describe}`)
  return 0
}

async function runVerifyReport(argv: string[], out: (text: string) => void, err: (text: string) => void): Promise<number> {
  const spec = { format: { type: "string" }, help: { type: "boolean" }, "trust-key": { type: "string", multiple: true }, "expect-every": { type: "string" }, after: { type: "string" } } as const
  let parsed: ReturnType<typeof parseArgs<{ options: typeof spec; allowPositionals: true; strict: true }>>
  try {
    parsed = parseArgs({ args: argv, options: spec, allowPositionals: true, strict: true })
  } catch {
    err(VERIFY_USAGE)
    return 4
  }
  if (parsed.values.help) {
    out(VERIFY_USAGE)
    return 0
  }
  const format = parsed.values.format ?? "text"
  const trustKeys = parsed.values["trust-key"] ?? []
  const expectEvery = parsed.values["expect-every"]
  const expectEveryMs = expectEvery === undefined ? undefined : parseDuration(expectEvery)
  const after = parsed.values.after
  // A report digest has the same shape as a key fingerprint: sha256 and 64 hex digits.
  if ((format !== "text" && format !== "json") || parsed.positionals.length !== 1 || !trustKeys.every(isFingerprint) || expectEveryMs === null || (after !== undefined && !isFingerprint(after))) {
    err(VERIFY_USAGE)
    return 4
  }
  const outcome = await verifyReportFile(path.resolve(parsed.positionals[0]!), { trustKeys, expectEveryMs, after })
  if (format === "json") out(JSON.stringify(outcome.json, null, 2) + "\n")
  else (outcome.code === 4 ? err : out)(outcome.text)
  return outcome.code
}

const SIGNAL_NUMBERS: Record<string, number> = { SIGHUP: 1, SIGINT: 2, SIGTERM: 15 }
/** The longest the clean-up after a signal may take before the process exits anyway. */
export const INTERRUPT_CLEANUP_MS = 120_000

/**
 * On SIGINT, SIGTERM or SIGHUP: stop the check's child processes, remove the throwaway server, its
 * container and volume, and the private copy of the backup, then exit with 128 + the signal number.
 * A second signal does not cut the clean-up short; the clean-up is bounded by INTERRUPT_CLEANUP_MS.
 */
export function installSignalHandlers(err: (text: string) => void = (text) => void process.stderr.write(text)): void {
  for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"] as const) {
    process.on(signal, () => {
      const exitCode = 128 + SIGNAL_NUMBERS[interrupted() ?? signal]!
      if (interrupted()) {
        err(`kryptlox-restore-check: ${signal} received again; still cleaning up.\n`)
        return
      }
      err(`kryptlox-restore-check: ${signal} received; removing the throwaway server and the copy of the backup.\n`)
      const timer = setTimeout(() => process.exit(exitCode), INTERRUPT_CLEANUP_MS)
      timer.unref()
      void interruptAll(signal).finally(() => {
        process.exitCode = exitCode
        // The run itself finishes (and writes its "interrupted" report) once the clean-up is done;
        // a run that was not in the check (keygen, verify-report) exits now.
        setTimeout(() => process.exit(exitCode), 30_000).unref()
      })
    })
  }
}

/** True when this file is the program: run directly, or through a link to it such as npm's bin link. */
function isMain(): boolean {
  if (!process.argv[1]) return false
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
}

if (isMain()) {
  installSignalHandlers()
  runCli(process.argv.slice(2)).then(
    (code) => {
      const signal = interrupted()
      process.exitCode = signal ? 128 + SIGNAL_NUMBERS[signal]! : code
    },
    () => {
      const signal = interrupted()
      const next = nextStep("internal")
      process.stderr.write(`kryptlox-restore-check: the check could not run. Next: ${next.fix} Docs: ${next.docs}\n`)
      if (wantsJson(process.argv.slice(2))) process.stdout.write(errorJson("internal", "The check could not run."))
      process.exitCode = signal ? 128 + SIGNAL_NUMBERS[signal]! : EXIT.environment
    },
  )
}
