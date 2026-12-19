/**
 * The restore check: take a PostgreSQL backup file you provide (pg_dump custom format, directory or
 * tar), restore it into a throwaway PostgreSQL server on this machine, count what was restored, and
 * report. It tests backup files you provide, not a hosting company's built-in backups.
 *
 * It never connects to your database: there is no connection string, no source and no live mode.
 * Nothing is sent anywhere: no account, no token, no upload, no telemetry, no update check. The only
 * network use is the docker target pulling the PostgreSQL server image when this machine does not
 * have it. The report holds names, counts and digests, never row values.
 *
 * The throwaway server is either a docker container (`docker` target: no network, socket only,
 * capped) or a local PostgreSQL process from the installed server binaries (`local` target: socket
 * only, no TCP listener). The backup is restored by a role that is not a superuser: code in a backup
 * runs during the restore. Everything is removed on every path, including Ctrl-C, SIGTERM and
 * SIGHUP (interruptAll).
 */
import { execFile, spawn, spawnSync, type ChildProcess } from "node:child_process"
import { createHash, randomBytes, randomInt } from "node:crypto"
import { createReadStream, createWriteStream, existsSync, readdirSync, statSync } from "node:fs"
import { chmod, chown, lstat, mkdir, mkdtemp, open, readdir, realpath, rm, stat, writeFile } from "node:fs/promises"
import os from "node:os"
import path from "node:path"
import { pipeline } from "node:stream/promises"
import { Transform } from "node:stream"
import pg from "pg"
import { resolvePgTool } from "./pg-tools.js"
import { countRows, OBJECT_KINDS, readInventory, type ObjectKind } from "./inventory.js"
import { nextStep, type FailureCode } from "./errors.js"

export const REPORT_FORMAT = "kryptlox.restore-check.v1"
/** On every report, signed or not: whoever ran the check also controls this machine and the key. */
export const REPORT_LABEL = "Self-signed, not independently verified."
/** What the check tests, said wherever a person reads its output. */
export const SCOPE_NOTE = "This tests backup files you provide, not a hosting company's built-in backups."
const CONTAINER_LABEL = "kryptlox.restore-check=1"
/**
 * Which run's container it is: a hash of the temp root (RUNNER_TEMP in CI). The action's clean-up
 * step removes only containers with its own runner's scope, never a concurrent job's.
 */
export const scopeOf = (tempRoot: string) => createHash("sha256").update(path.resolve(tempRoot)).digest("hex").slice(0, 16)
const RESTORE_DB = "restore_check"

/**
 * The role that restores and counts. A backup is untrusted input: its functions run during the
 * restore (index expressions, check constraints, materialized views) and the counting (type output
 * functions). As a superuser they could run `COPY ... TO PROGRAM` or read files as this machine's
 * user. This role is not a superuser and cannot bypass RLS; it owns only the restore database. The
 * superuser only creates it, the database and the backup's extensions (from the server's own files).
 */
export const RESTORE_ROLE = "restore_check"

export type TargetKind = "auto" | "docker" | "local"
export type BackupFormat = "custom" | "directory" | "tar"

export type RestoreCheckOptions = {
  /** The backup: a pg_dump custom-format or tar file, or a directory-format folder. */
  dumpPath: string
  excludeSchemas: string[]
  /** Where the throwaway server runs. auto: docker when it is available, else the local binaries. */
  target?: TargetKind
  /** docker target: the image. Default `postgres:<major>`, major = the backup's. */
  postgresImage?: string
  postgresMajor?: number
  maxDumpBytes: number
  timeoutMs: number
  /** A directory for the private copy of the backup and the throwaway server's files; removed afterwards. */
  tempRoot: string
  context: { repository: string | null; commit: string | null; runUrl: string | null }
  env?: NodeJS.ProcessEnv
  log?: (line: string) => void
  now?: () => Date
  /** Tests only: called with the restore role's connection once the backup has restored. */
  testHooks?: { afterRestore?: (restored: pg.Client, server: { kind: "docker" | "local"; container: string | null; socketDir: string }) => Promise<void> }
}

export type TableResult = { schema: string; name: string; rows: number }

export type RestoreCheckReport = {
  format: typeof REPORT_FORMAT
  verifier: "self"
  label: typeof REPORT_LABEL
  scope: typeof SCOPE_NOTE
  result: "passed" | "failed"
  failure: { code: string; detail: string } | null
  context: RestoreCheckOptions["context"]
  startedAt: string
  finishedAt: string
  durationSeconds: number
  /** The backup as it was copied before the restore: the digest is of exactly the bytes restored. */
  backup: { format: BackupFormat; bytes: number; sha256: string; dumpedFrom: string | null } | null
  excludedSchemas: string[]
  target: { kind: "docker" | "local" | null; image: string | null; serverVersion: string | null }
  restore: { durationSeconds: number | null }
  tables: TableResult[]
  /** How many objects of each kind the restored copy has (names are not listed). */
  objects: Record<ObjectKind, number> | null
  extensions: string[]
  /**
   * Roles the backup's policies name that a fresh server does not have (Supabase's anon,
   * authenticated, service_role and the like), created on the throwaway server only, as NOLOGIN
   * roles with no privileges, so the restore does not fail on them.
   */
  placeholderRoles: string[]
  warnings: string[]
  /** What this run did not check. Always populated; never silently empty. */
  notExercised: string[]
}

export class RestoreCheckFailure extends Error {
  constructor(
    readonly code: FailureCode,
    detail: string,
  ) {
    super(detail)
  }
}

// --- Interrupts -----------------------------------------------------------------------------------
//
// Every child process the check starts is tracked, and every run registers its clean-up. On a
// signal, interruptAll() kills the children, then runs every clean-up at once (each is idempotent:
// the run's own `finally` gets the same promise). The CLI waits for that, then exits non-zero.

const children = new Set<ChildProcess>()
const cleanups = new Set<() => Promise<void>>()
let interruptedBy: NodeJS.Signals | null = null

export function interrupted(): NodeJS.Signals | null {
  return interruptedBy
}

/** Stop every run: kill the check's child processes, then remove every throwaway server and work directory. */
export async function interruptAll(signal: NodeJS.Signals): Promise<void> {
  interruptedBy ??= signal
  for (const child of children) child.kill("SIGKILL")
  await Promise.allSettled([...cleanups].map((cleanup) => cleanup()))
}

/** Tests only: forget an interrupt, so the next run in the same process starts clean. */
export function resetInterruptForTests(): void {
  interruptedBy = null
}

function interruptFailure(): RestoreCheckFailure {
  return new RestoreCheckFailure("interrupted", `The check was stopped by ${interruptedBy ?? "a signal"} before it finished.`)
}

type Run = { code: number; stdout: string; stderr: string }

/**
 * One program, with an explicit environment. `detached` runs it in its own process group, so a
 * second Ctrl-C at the terminal cannot stop a clean-up command half way.
 */
function run(file: string, args: string[], options: { env?: NodeJS.ProcessEnv; timeoutMs: number; detached?: boolean }): Promise<Run> {
  return new Promise((resolve) => {
    let child: ChildProcess
    try {
      child = execFile(
        file,
        args,
        { env: options.env ?? { PATH: process.env.PATH ?? "" }, timeout: Math.max(1000, options.timeoutMs), maxBuffer: 32 << 20, killSignal: "SIGKILL", ...(options.detached ? { detached: true } : {}) },
        (error, stdout, stderr) => {
          children.delete(child)
          const code = error ? (typeof (error as { code?: unknown }).code === "number" ? (error as { code: number }).code : 1) : 0
          resolve({ code, stdout: String(stdout), stderr: String(stderr) })
        },
      )
    } catch {
      resolve({ code: 1, stdout: "", stderr: "" })
      return
    }
    if (!options.detached) children.add(child)
  })
}

/**
 * Refuses anything that looks like a database connection: a URL (postgres://, postgresql:// or any
 * scheme) or a libpq keyword string (host=..., dbname=...). The check never connects to a database.
 */
export function looksLikeConnectionString(text: string): boolean {
  const value = text.trim()
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(value) || /(^|\s)(host|hostaddr|dbname|user|password|port|service|sslmode)\s*=/i.test(value)
}

export const CONNECTION_REFUSAL =
  "This tool tests a backup file you provide; it never connects to a database. Make a backup with pg_dump first (see the README: making a backup), then pass the file."

/**
 * A pg_restore or server error with anything that could carry row values removed: DETAIL lines
 * (duplicate keys and the like), and quoted literals and key=(value) parts of the message.
 */
export function redactError(text: string): string {
  const line =
    text
      .split("\n")
      .map((l) => l.trim())
      .find((l) => /error:/i.test(l) && !/^DETAIL:/i.test(l)) ?? text.split("\n")[0] ?? ""
  return line
    .replace(/\(([^()]*)\)=\(([^()]*)\)/g, "($1)=(…)")
    .replace(/"[^"]*"/g, (quotedText) => (/^"[a-z_][a-z0-9_$.]*"$/i.test(quotedText) ? quotedText : '"…"'))
    .replace(/'[^']*'/g, "'…'")
    .slice(0, 300)
}

function classifyRestoreError(stderr: string): RestoreCheckFailure {
  const ext = /extension "([^"]+)" is not available|could not open extension control file "[^"]*\/([^/"]+)\.control"/.exec(stderr)
  if (ext) return new RestoreCheckFailure("restore_missing_extension", `The restore needs the extension "${ext[1] ?? ext[2]}", which the throwaway server does not have. Use the docker target with an image that has it (--postgres-image).`)
  if (/must be superuser|permission denied to (?:create extension|COPY to or from)|permission denied for language|must have privileges of pg_/.test(stderr)) {
    return new RestoreCheckFailure("restore_needs_superuser", `The backup contains something only a superuser can restore (${redactError(stderr) || "permission denied"}). The check restores as an unprivileged role on purpose: code in a backup runs during the restore.`)
  }
  const role = /role "([^"]+)" does not exist/.exec(stderr)
  if (role) return new RestoreCheckFailure("restore_missing_role", `The restore needs the role "${role[1]}".`)
  return new RestoreCheckFailure("restore_failed", redactError(stderr) || "pg_restore failed.")
}

// --- The backup ---------------------------------------------------------------------------------

/** A hashing pass-through with a byte limit. */
function hashing(hash: ReturnType<typeof createHash>, counter: { bytes: number }, maxBytes: number): Transform {
  return new Transform({
    transform(chunk: Buffer, _encoding, done) {
      counter.bytes += chunk.length
      if (counter.bytes > maxBytes) return done(new RestoreCheckFailure("dump_too_large", `The backup is larger than max-dump-bytes (${maxBytes}).`))
      hash.update(chunk)
      done(null, chunk)
    },
  })
}

async function copyFile(from: string, to: string, maxBytes: number, counter: { bytes: number }): Promise<string> {
  const hash = createHash("sha256")
  await pipeline(createReadStream(from), hashing(hash, counter, maxBytes), createWriteStream(to, { mode: 0o600, flags: "wx" }))
  return hash.digest("hex")
}

async function sniff(file: string): Promise<BackupFormat | "plain" | null> {
  const handle = await open(file, "r")
  try {
    const head = Buffer.alloc(512)
    const { bytesRead } = await handle.read(head, 0, 512, 0)
    if (bytesRead >= 5 && head.subarray(0, 5).toString("latin1") === "PGDMP") return "custom"
    if (bytesRead >= 262 && head.subarray(257, 262).toString("latin1") === "ustar") return "tar"
    const text = head.subarray(0, bytesRead).toString("utf8")
    if (/^\s*(--|SET |CREATE |SELECT |\\connect)/.test(text)) return "plain"
    return null
  } finally {
    await handle.close()
  }
}

/**
 * Copies the backup into the run's private directory (0700, files 0600) and hashes exactly the bytes
 * copied, so the digest in the report is of what was restored, even if the original changes while the
 * check runs. A directory-format backup is hashed as sorted `name sha256` lines.
 */
async function copyBackup(input: string, work: string, maxBytes: number): Promise<{ path: string; format: BackupFormat; bytes: number; sha256: string }> {
  let resolved: string
  try {
    resolved = await realpath(input)
  } catch {
    throw new RestoreCheckFailure("dump_unreadable", "The backup file or folder does not exist, or cannot be read.")
  }
  const info = await stat(resolved)
  const counter = { bytes: 0 }
  if (info.isDirectory()) {
    const entries = await readdir(resolved, { withFileTypes: true })
    if (!entries.some((entry) => entry.name === "toc.dat")) throw new RestoreCheckFailure("dump_unreadable", "The folder is not a pg_dump directory-format backup (it has no toc.dat).")
    const target = path.join(work, "backup.d")
    await mkdir(target, { mode: 0o700 })
    const lines: string[] = []
    for (const entry of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const from = path.join(resolved, entry.name)
      const kind = await lstat(from)
      if (!kind.isFile() || !/^[A-Za-z0-9._-]+$/.test(entry.name)) throw new RestoreCheckFailure("dump_unreadable", "The backup folder holds something other than pg_dump's own files (a link, a folder or an unexpected name).")
      lines.push(`${entry.name} ${await copyFile(from, path.join(target, entry.name), maxBytes, counter)}`)
    }
    const sha256 = createHash("sha256").update(lines.join("\n") + "\n", "utf8").digest("hex")
    return { path: target, format: "directory", bytes: counter.bytes, sha256 }
  }
  if (!info.isFile()) throw new RestoreCheckFailure("dump_unreadable", "The backup is neither a file nor a folder.")
  if (info.size > maxBytes) throw new RestoreCheckFailure("dump_too_large", `The backup is larger than max-dump-bytes (${maxBytes}).`)
  const format = await sniff(resolved)
  if (format === "plain") throw new RestoreCheckFailure("dump_unreadable", "This looks like a plain SQL file. The check needs a pg_dump custom-format file (pg_dump -Fc) or directory (pg_dump -Fd).")
  if (format === null) throw new RestoreCheckFailure("dump_unreadable", "This is not a pg_dump backup the check can read (custom format, directory or tar).")
  const target = path.join(work, format === "tar" ? "backup.tar" : "backup.dump")
  const sha256 = await copyFile(resolved, target, maxBytes, counter)
  return { path: target, format, bytes: counter.bytes, sha256 }
}

/**
 * pg_restore could not list the backup. An archive from a newer pg_dump than this pg_restore is
 * client_too_old (the machine, exit 3), not dump_unreadable (a finding about the backup, exit 1).
 */
async function listFailure(pgRestore: string, stderr: string, message: string, timeoutMs: number): Promise<RestoreCheckFailure> {
  if (!/unsupported version \([0-9.]+\) in file header/.test(stderr)) return new RestoreCheckFailure("dump_unreadable", message)
  const version = await run(pgRestore, ["--version"], { timeoutMs: Math.min(timeoutMs, 10_000) }).catch(() => null)
  const found = version && version.code === 0 ? /\(PostgreSQL\) (\d+(?:\.\d+)?)/.exec(version.stdout)?.[1] : undefined
  const which = found ? `This machine's pg_restore is PostgreSQL ${found}, older` : "This machine's pg_restore is older"
  return new RestoreCheckFailure(
    "client_too_old",
    `${which} than the pg_dump that made the backup, so it cannot read the file. The backup itself was not judged. Install a newer PostgreSQL client or set RESTORE_CHECK_PG_BINDIR.`,
  )
}

/** The backup's header, from pg_restore --list: the major version it was dumped from. */
async function backupHeader(pgRestore: string, backup: string, timeoutMs: number): Promise<{ major: number; dumpedFrom: string }> {
  const list = await run(pgRestore, ["--list", backup], { timeoutMs })
  if (interruptedBy) throw interruptFailure()
  if (list.code !== 0) throw await listFailure(pgRestore, list.stderr, "pg_restore could not read the backup (it must be a pg_dump custom-format file, directory or tar).", timeoutMs)
  const version = /Dumped from database version: (\d+)(\.\d+)?/.exec(list.stdout)
  if (!version) throw new RestoreCheckFailure("dump_unreadable", "The backup does not say which PostgreSQL version it came from.")
  return { major: Number(version[1]), dumpedFrom: `${version[1]}${version[2] ?? ""}` }
}

// --- The throwaway server ------------------------------------------------------------------------

/** A throwaway server: started once, reached on its Unix socket only, removed on every path. */
interface ThrowawayServer {
  readonly kind: "docker" | "local"
  readonly image: string | null
  readonly container: string | null
  readonly socketDir: string
  serverVersion: string | null
  start(deadline: () => number, log: (line: string) => void): Promise<void>
  /** A client on the server's socket: as RESTORE_ROLE unless `user` says otherwise. */
  client(database: string, timeoutMs: number, user?: string): pg.Client
  remove(): Promise<void>
}

/**
 * The only place the check makes a database connection: to the throwaway server's Unix socket,
 * whose directory only this user can enter. `host` is always that directory, never a network host.
 */
function socketClient(socketDir: string, database: string, timeoutMs: number, user: string): pg.Client {
  if (!path.isAbsolute(socketDir)) throw new Error("the throwaway server's socket directory must be an absolute path")
  return new pg.Client({ host: socketDir, user, database, application_name: "kryptlox-restore-check", statement_timeout: Math.max(1000, timeoutMs) })
}

/** A uid (and gid) in 60000-64999 that no host account or group has. */
function unusedHostId(): number {
  for (let attempt = 0; attempt < 50; attempt++) {
    const id = 60000 + randomInt(5000)
    const taken = ["passwd", "group"].some((db) => spawnSync("getent", [db, String(id)], { stdio: "ignore", env: { PATH: process.env.PATH ?? "" } }).status === 0)
    if (!taken) return id
  }
  throw new RestoreCheckFailure("target_start_failed", "No unused user id was found for the throwaway container.")
}

/**
 * Whether the docker daemon runs rootless, from `docker info --format '{{json .SecurityOptions}}'`.
 * Anything unreadable counts as rootful.
 */
export function isRootlessDocker(securityOptions: string): boolean {
  let parsed: unknown
  try {
    parsed = JSON.parse(securityOptions)
  } catch {
    return false
  }
  return Array.isArray(parsed) && parsed.some((option) => typeof option === "string" && option.split(",").includes("name=rootless"))
}

/** Docker's own variables (which daemon, TLS), and nothing else, for the docker commands. */
function dockerEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { PATH: process.env.PATH ?? "" }
  for (const name of ["HOME", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "XDG_RUNTIME_DIR"]) if (process.env[name]) env[name] = process.env[name]
  return env
}

async function dockerIsRootless(): Promise<boolean> {
  const info = await run("docker", ["info", "--format", "{{json .SecurityOptions}}"], { env: dockerEnv(), timeoutMs: 30_000 })
  return info.code === 0 && isRootlessDocker(info.stdout.trim())
}

/** Where the throwaway server keeps its files: a host directory (rootful) or a named volume (rootless). */
export type DockerData = { kind: "bind"; dir: string } | { kind: "volume"; name: string }

/** The `docker run` arguments of the throwaway server: no network, socket only, capped. */
export function dockerServerArgs(options: { name: string; scope: string; image: string; user: string; data: DockerData; socketDir: string }): string[] {
  const data =
    options.data.kind === "bind"
      ? ["-v", `${options.data.dir}:/var/lib/postgresql/data`]
      : ["--mount", `type=volume,src=${options.data.name},dst=/var/lib/postgresql/data,volume-nocopy`]
  return [
    "run", "-d", "--name", options.name, "--label", CONTAINER_LABEL, "--label", `kryptlox.restore-check.scope=${options.scope}`,
    "--network", "none",
    "--user", options.user,
    "--memory", "2g", "--memory-swap", "2g", "--cpus", "2", "--pids-limit", "512",
    "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
    "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
    ...data, "-v", `${options.socketDir}:/var/run/postgresql`,
    "-e", "PGDATA=/var/lib/postgresql/data/pg",
    // Socket only, in a directory only this user can reach: no password is needed.
    "-e", "POSTGRES_HOST_AUTH_METHOD=trust",
    options.image, "postgres", "-c", "listen_addresses=",
  ]
}

/**
 * The `docker run` arguments of a rootless helper: the image's own chown, as the container's root
 * (this user on the host), with no network, a read-only root, and only the capabilities to change
 * owners and to read the directories it was given.
 */
export function dockerHelperArgs(options: { name: string; scope: string; image: string; socketDir: string; volume: string | null; chown: string[] }): string[] {
  return [
    "run", "--rm", "--name", options.name, "--label", CONTAINER_LABEL, "--label", `kryptlox.restore-check.scope=${options.scope}`,
    "--network", "none",
    "--user", "0:0",
    "--memory", "256m", "--pids-limit", "64",
    "--read-only",
    "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_READ_SEARCH", "--security-opt", "no-new-privileges",
    "-v", `${options.socketDir}:/rc/sock`,
    ...(options.volume ? ["--mount", `type=volume,src=${options.volume},dst=/rc/data,volume-nocopy`] : []),
    "--entrypoint", "chown",
    options.image, ...options.chown,
  ]
}

/**
 * docker target: no network, socket only, capped.
 *
 * Rootless docker maps the container's root to this user and every other container user to a
 * subordinate id this user does not own, so the rootful layout cannot start. Rootless, the server
 * runs as the image's postgres account, its files live in a named volume the check creates and
 * removes, and a helper container hands the socket directory to that account and back. The socket
 * directory sits inside a directory only this user can enter, which keeps other users off the
 * trust-auth socket.
 */
class DockerServer implements ThrowawayServer {
  readonly kind = "docker" as const
  readonly name = `kryptlox-restore-check-${randomBytes(6).toString("hex")}`
  serverVersion: string | null = null
  rootless = false
  private socketHandedOver = false
  private volumeCreated = false
  constructor(
    readonly image: string,
    readonly socketDir: string,
    readonly dataDir: string,
    readonly scope: string,
  ) {}

  get container(): string {
    return this.name
  }

  private get volume(): string {
    return `${this.name}-data`
  }

  async start(deadline: () => number, log: (line: string) => void): Promise<void> {
    const env = dockerEnv()
    // Pull only an image this machine does not have.
    const present = await run("docker", ["image", "inspect", "--format", "{{.Id}}", this.image], { env, timeoutMs: 30_000 })
    if (present.code !== 0) log(`pulling ${this.image} (the only network use of this tool)`)
    const pull = present.code === 0 ? present : await run("docker", ["pull", "--quiet", this.image], { env, timeoutMs: Math.min(deadline(), 600_000) })
    if (pull.code !== 0) throw new RestoreCheckFailure("target_image_unavailable", `The image ${this.image} could not be pulled.`)
    this.rootless = await dockerIsRootless()
    let user: string
    let data: DockerData
    if (this.rootless) {
      log("docker is rootless: the server runs as the image's postgres account, its files in a volume the check removes")
      await this.prepareRootless(deadline)
      user = "postgres"
      data = { kind: "volume", name: this.volume }
    } else {
      // This user's own uid, so the check can reach the socket and remove the files. PostgreSQL
      // refuses to run as root: as root, the container uses an id no host account has.
      let uid = process.getuid?.() ?? 1000
      let gid = process.getgid?.() ?? 1000
      if (uid === 0) {
        uid = unusedHostId()
        gid = uid
        await chown(this.socketDir, uid, gid)
        await chown(this.dataDir, uid, gid)
      }
      user = `${uid}:${gid}`
      data = { kind: "bind", dir: this.dataDir }
    }
    const started = await run("docker", dockerServerArgs({ name: this.name, scope: this.scope, image: this.image, user, data, socketDir: this.socketDir }), {
      env,
      timeoutMs: Math.min(deadline(), 120_000),
    })
    if (started.code !== 0) throw new RestoreCheckFailure("target_start_failed", "The throwaway PostgreSQL container could not be started.")
    log(`throwaway server ${this.name} started from ${this.image}, no network`)
    // The image's entrypoint runs a temporary server first; wait for the final one.
    const until = Date.now() + Math.min(deadline(), 180_000)
    while (Date.now() < until) {
      const logs = await run("docker", ["logs", this.name], { env, timeoutMs: 10_000 })
      const all = logs.stdout + logs.stderr
      const state = await run("docker", ["inspect", "-f", "{{.State.Running}}", this.name], { env, timeoutMs: 10_000 })
      if (interruptedBy) throw interruptFailure()
      if (state.stdout.trim() !== "true") throw new RestoreCheckFailure("target_start_failed", "The throwaway PostgreSQL server stopped during start-up.")
      if (/PostgreSQL init process complete/.test(all) && /ready to accept connections[\s\S]*ready to accept connections/.test(all)) return
      await new Promise((resolve) => setTimeout(resolve, 500))
    }
    throw new RestoreCheckFailure("target_start_failed", "The throwaway PostgreSQL server did not become ready.")
  }

  /**
   * Rootless only: refuse unless the socket directory's parent is a directory the check made for this
   * user alone (owned by this user, mode 0700); create the data volume; open the socket directory to
   * traversal (the private parent still keeps others out); and hand it and the volume to the image's
   * postgres account.
   */
  private async prepareRootless(deadline: () => number): Promise<void> {
    const parent = await stat(path.dirname(this.socketDir))
    const own = await stat(this.socketDir)
    const uid = process.getuid?.()
    if ((parent.mode & 0o777) !== 0o700 || (uid !== undefined && (parent.uid !== uid || own.uid !== uid))) {
      throw new RestoreCheckFailure("target_start_failed", "The socket directory is not inside a private directory of the check's own; the rootless server was not started.")
    }
    const created = await run("docker", ["volume", "create", "--label", CONTAINER_LABEL, "--label", `kryptlox.restore-check.scope=${this.scope}`, this.volume], { env: dockerEnv(), timeoutMs: 30_000 })
    if (created.code !== 0) throw new RestoreCheckFailure("target_start_failed", "The throwaway server's data volume could not be created.")
    this.volumeCreated = true
    await chmod(this.socketDir, 0o711)
    this.socketHandedOver = true
    const handed = await this.helper("setup", this.volume, ["postgres:postgres", "/rc/sock", "/rc/data"], Math.min(deadline(), 120_000))
    if (handed.code !== 0) throw new RestoreCheckFailure("target_start_failed", "The throwaway server's directories could not be handed to its postgres account.")
  }

  /** One helper run; the helper container is removed whatever happens. */
  private async helper(purpose: string, volume: string | null, args: string[], timeoutMs: number): Promise<Run> {
    const name = `${this.name}-${purpose}`
    try {
      return await run("docker", dockerHelperArgs({ name, scope: this.scope, image: this.image, socketDir: this.socketDir, volume, chown: args }), { env: dockerEnv(), timeoutMs, detached: purpose === "cleanup" })
    } finally {
      await run("docker", ["rm", "-f", "-v", name], { env: dockerEnv(), timeoutMs: 60_000, detached: true })
    }
  }

  client(database: string, timeoutMs: number, user = RESTORE_ROLE): pg.Client {
    return socketClient(this.socketDir, database, timeoutMs, user)
  }

  async remove(): Promise<void> {
    try {
      await run("docker", ["rm", "-f", "-v", this.name], { env: dockerEnv(), timeoutMs: 60_000, detached: true })
    } finally {
      try {
        // Rootless: the socket directory and what the server left in it go back to this user.
        if (this.socketHandedOver) {
          await this.helper("cleanup", null, ["-R", "0:0", "/rc/sock"], 60_000)
          this.socketHandedOver = false
        }
      } finally {
        if (this.volumeCreated) {
          const removed = await run("docker", ["volume", "rm", "-f", this.volume], { env: dockerEnv(), timeoutMs: 60_000, detached: true })
          if (removed.code === 0) this.volumeCreated = false
        }
      }
    }
  }
}

/** The installed PostgreSQL server binaries (initdb, postgres), newest major first, or of one major. */
export function findServerBinaries(options: { env?: NodeJS.ProcessEnv; major?: number; root?: string } = {}): { binDir: string; major: number } | null {
  const has = (dir: string) => ["initdb", "postgres"].every((name) => existsSync(path.join(dir, name)))
  const explicit = options.env?.RESTORE_CHECK_PG_BINDIR?.trim()
  const majorOf = (dir: string) => {
    const out = spawnSync(path.join(dir, "postgres"), ["--version"], { encoding: "utf8", timeout: 10_000, env: { PATH: process.env.PATH ?? "" } })
    return Number(/(\d+)(?:\.\d+)?/.exec(out.stdout ?? "")?.[1] ?? NaN)
  }
  if (explicit) {
    if (!has(explicit)) return null
    const major = majorOf(explicit)
    return Number.isFinite(major) && (options.major === undefined || options.major === major) ? { binDir: explicit, major } : null
  }
  const root = options.root ?? "/usr/lib/postgresql"
  let majors: number[] = []
  try {
    majors = readdirSync(root).filter((entry) => /^\d+$/.test(entry)).map(Number).sort((a, b) => b - a)
  } catch {
    majors = []
  }
  for (const major of majors) {
    if (options.major !== undefined && major !== options.major) continue
    const binDir = path.join(root, String(major), "bin")
    if (has(binDir)) return { binDir, major }
  }
  return null
}

/** The uid and gid of the `postgres` account, or null. */
function postgresAccount(): { uid: number; gid: number } | null {
  const env = { PATH: process.env.PATH ?? "" }
  const uid = spawnSync("id", ["-u", "postgres"], { encoding: "utf8", env })
  const gid = spawnSync("id", ["-g", "postgres"], { encoding: "utf8", env })
  const u = Number(uid.stdout?.trim())
  const g = Number(gid.stdout?.trim())
  return uid.status === 0 && gid.status === 0 && Number.isInteger(u) && Number.isInteger(g) && u > 0 ? { uid: u, gid: g } : null
}

/**
 * The first directory on the way to `dir` (from the root down, `dir` itself excluded) that the
 * account cannot enter, judged by owner, group and other search bits. Used only to explain a failure.
 */
export function unreachableAncestor(
  dir: string,
  account: { uid: number; gid: number },
  statOf: (dir: string) => { mode: number; uid: number; gid: number },
): string | null {
  const parts = path.resolve(dir).split(path.sep).filter(Boolean)
  for (let depth = 0; depth < parts.length; depth++) {
    const ancestor = path.sep + parts.slice(0, depth).join(path.sep)
    let info: { mode: number; uid: number; gid: number }
    try {
      info = statOf(ancestor)
    } catch {
      return ancestor
    }
    const bit = info.uid === account.uid ? 0o100 : info.gid === account.gid ? 0o010 : 0o001
    if (account.uid !== 0 && (info.mode & bit) === 0) return ancestor
  }
  return null
}

/**
 * local target: initdb and postgres from the installed binaries, in a private directory, as the
 * current user, or as the `postgres` account when started as root (PostgreSQL refuses to run as
 * root). No TCP listener (listen_addresses is empty): the only way in is the Unix socket in a
 * directory only this user can enter. Durability is off: it is thrown away.
 */
class LocalServer implements ThrowawayServer {
  readonly kind = "local" as const
  readonly image = null
  readonly container = null
  serverVersion: string | null = null
  private child: ChildProcess | null = null
  private exited = false
  /** As root: the postgres account's own private directory (the run's may not be reachable). */
  private ownDir: string | null = null
  constructor(
    readonly binDir: string,
    public socketDir: string,
    public dataDir: string,
    readonly runAs: { uid: number; gid: number } | null,
  ) {}

  async start(deadline: () => number, log: (line: string) => void): Promise<void> {
    const env: NodeJS.ProcessEnv = { PATH: process.env.PATH ?? "", LANG: "C.UTF-8", LC_ALL: "C.UTF-8" }
    // The image's entry point gives a uid without an account one through nss_wrapper (initdb needs a
    // user name); pass that on, and nothing else.
    if (!this.runAs) {
      for (const name of ["LD_PRELOAD", "NSS_WRAPPER_PASSWD", "NSS_WRAPPER_GROUP"]) if (process.env[name]) env[name] = process.env[name]
    }
    if (this.runAs) {
      this.ownDir = await mkdtemp(path.join(os.tmpdir(), "restore-check-srv-"))
      this.dataDir = path.join(this.ownDir, "data")
      this.socketDir = path.join(this.ownDir, "sock")
      await mkdir(this.dataDir, { mode: 0o700 })
      await mkdir(this.socketDir, { mode: 0o700 })
      for (const dir of [this.ownDir, this.dataDir, this.socketDir]) await chown(dir, this.runAs.uid, this.runAs.gid)
    }
    const ids = this.runAs ? { uid: this.runAs.uid, gid: this.runAs.gid } : {}
    const init = await new Promise<number>((resolve) => {
      const child = spawn(path.join(this.binDir, "initdb"), ["-D", path.join(this.dataDir, "pg"), "-U", "postgres", "--auth=trust", "--encoding=UTF8", "--no-instructions"], { env, stdio: "ignore", cwd: this.dataDir, ...ids })
      children.add(child)
      const timer = setTimeout(() => child.kill("SIGKILL"), Math.min(deadline(), 180_000))
      child.on("error", () => resolve(1))
      child.on("exit", (code) => {
        children.delete(child)
        clearTimeout(timer)
        resolve(code ?? 1)
      })
    })
    if (interruptedBy) throw interruptFailure()
    if (init !== 0) {
      if (this.runAs && this.ownDir && unreachableAncestor(this.ownDir, this.runAs, statSync)) {
        throw new RestoreCheckFailure(
          "target_start_failed",
          "initdb failed for the throwaway server: the postgres account cannot enter the system temp directory. Set TMPDIR to a directory it can enter, or run the check as an unprivileged user.",
        )
      }
      throw new RestoreCheckFailure("target_start_failed", "initdb failed for the throwaway server.")
    }
    this.child = spawn(
      path.join(this.binDir, "postgres"),
      ["-D", path.join(this.dataDir, "pg"), "-c", "listen_addresses=", "-c", `unix_socket_directories=${this.socketDir}`, "-c", "fsync=off", "-c", "full_page_writes=off", "-c", "synchronous_commit=off"],
      { env, stdio: ["ignore", "ignore", "ignore"], cwd: this.dataDir, ...ids },
    )
    this.child.on("exit", () => {
      this.exited = true
    })
    log(`throwaway server started from ${this.binDir}, socket only`)
    const until = Date.now() + Math.min(deadline(), 120_000)
    while (Date.now() < until) {
      if (this.exited) throw new RestoreCheckFailure("target_start_failed", "The throwaway PostgreSQL server stopped during start-up.")
      const probe = this.client("postgres", 5000, "postgres")
      try {
        await probe.connect()
        await probe.end()
        return
      } catch {
        await probe.end().catch(() => undefined)
      }
      await new Promise((resolve) => setTimeout(resolve, 250))
    }
    throw new RestoreCheckFailure("target_start_failed", "The throwaway PostgreSQL server did not become ready.")
  }

  client(database: string, timeoutMs: number, user = RESTORE_ROLE): pg.Client {
    return socketClient(this.socketDir, database, timeoutMs, user)
  }

  async remove(): Promise<void> {
    const child = this.child
    if (child && !this.exited) {
      const gone = new Promise<void>((resolve) => child.once("exit", () => resolve()))
      child.kill("SIGINT")
      const timer = setTimeout(() => child.kill("SIGKILL"), 10_000)
      await gone
      clearTimeout(timer)
    }
    if (this.ownDir) await rm(this.ownDir, { recursive: true, force: true })
  }
}

function dockerAvailable(): boolean {
  return spawnSync("docker", ["info", "--format", "{{.ServerVersion}}"], { stdio: "ignore", timeout: 15_000, env: dockerEnv() }).status === 0
}

function chooseServer(options: RestoreCheckOptions, dumpMajor: number, socketDir: string, dataDir: string): ThrowawayServer {
  const kind = options.target ?? "auto"
  const root = process.getuid?.() === 0
  const runAs = root ? postgresAccount() : null
  // auto prefers docker (no network at all) and uses local binaries without it.
  if (kind === "local" || (kind === "auto" && !options.postgresImage && !dockerAvailable())) {
    const found = findServerBinaries({ env: options.env, major: options.postgresMajor })
    const usable = found && found.major >= dumpMajor && (!root || runAs)
    if (usable) return new LocalServer(found.binDir, socketDir, dataDir, runAs)
    if (kind === "local" || !found || found.major < dumpMajor || (root && !runAs)) {
      if (root && !runAs) throw new RestoreCheckFailure("target_unavailable", "As root, the local target runs the server as the postgres account, and there is none. Run as an unprivileged user, or use the docker target.")
      throw new RestoreCheckFailure(
        "target_unavailable",
        found
          ? `The installed PostgreSQL server is ${found.major}, older than the backup's ${dumpMajor}.`
          : "Docker is not available and no PostgreSQL server binaries (initdb, postgres) were found. Install Docker or the PostgreSQL server package, or set RESTORE_CHECK_PG_BINDIR.",
      )
    }
  }
  const image = options.postgresImage ?? `postgres:${options.postgresMajor ?? dumpMajor}`
  return new DockerServer(image, socketDir, dataDir, scopeOf(options.tempRoot))
}

/**
 * Extensions the superuser creates for the backup: ones the server itself marks trusted (any
 * database owner could create them), and a short list of common data-type and index extensions.
 * Never one that reaches outside the database (dblink, postgres_fdw, file_fdw, adminpack...): the
 * restore role then tries itself, and fails with restore_needs_superuser.
 */
export const EXTENSION_ALLOW_LIST: readonly string[] = Object.freeze([
  "btree_gin", "btree_gist", "citext", "cube", "earthdistance", "fuzzystrmatch", "hstore", "intarray", "isn", "lo", "ltree",
  "pg_trgm", "pgcrypto", "postgis", "postgis_raster", "postgis_topology", "seg", "tablefunc", "tsm_system_rows", "unaccent", "uuid-ossp", "vector",
])

async function creatableExtension(admin: pg.Client, name: string): Promise<boolean> {
  const available = await admin.query("select 1 from pg_available_extensions where name = $1", [name])
  if (available.rowCount !== 1) return false
  if (EXTENSION_ALLOW_LIST.includes(name)) return true
  // pg_available_extension_versions.trusted exists from PostgreSQL 13.
  const hasTrusted = await admin.query("select 1 from pg_attribute where attrelid = 'pg_catalog.pg_available_extension_versions'::regclass and attname = 'trusted'")
  if (hasTrusted.rowCount !== 1) return false
  const trusted = await admin.query("select bool_or(trusted) as t from pg_available_extension_versions where name = $1", [name])
  return trusted.rows[0]?.t === true
}

/**
 * The backup's extensions, created by the superuser from the throwaway server's own files, in the
 * schema the backup names when that schema already exists (public). The restore role then restores
 * the rest from a list without those entries and their comments (it does not own them). Others are
 * left to the restore, which fails with restore_needs_superuser if they are untrusted. Untrusted
 * procedural languages are never created. Returns the restore's list file.
 */
async function prepareExtensions(server: ThrowawayServer, pgRestore: string, backup: string, work: string, deadline: () => number, notExercised: string[]): Promise<string> {
  const listed = await run(pgRestore, ["--list", backup], { timeoutMs: deadline() })
  if (interruptedBy) throw interruptFailure()
  if (listed.code !== 0) throw await listFailure(pgRestore, listed.stderr, "pg_restore could not read the backup's table of contents.", deadline())
  const lines = listed.stdout.split("\n")
  const extensionLines = lines.filter((line) => /^\d+; \d+ \d+ EXTENSION - /.test(line))
  const created = new Set<string>()
  if (extensionLines.length > 0) {
    const only = path.join(work, "extensions.list")
    await writeFile(only, extensionLines.join("\n") + "\n", { mode: 0o600 })
    const sql = await run(pgRestore, ["--use-list", only, "--file", "-", backup], { timeoutMs: deadline() })
    const admin = server.client(RESTORE_DB, deadline(), "postgres")
    await admin.connect()
    try {
      for (const match of sql.stdout.matchAll(/^CREATE EXTENSION IF NOT EXISTS ("(?:[^"]|"")+"|[a-z_][a-z0-9_$]*) WITH SCHEMA ([a-z_][a-z0-9_$]*);$/gm)) {
        const name = match[1]!.startsWith('"') ? match[1]!.slice(1, -1).replace(/""/g, '"') : match[1]!
        if (match[2] !== "public" || /^pl.*u$/.test(name)) continue
        if (!(await creatableExtension(admin, name))) continue
        await admin.query(`create extension if not exists "${name.replace(/"/g, '""')}" with schema public`)
        created.add(name)
      }
    } finally {
      await admin.end().catch(() => undefined)
    }
  }
  if (created.size > 0) notExercised.push(`Extensions were created by the throwaway server's superuser from its own files, not from the backup: ${[...created].sort().join(", ")}.`)
  const keep = lines.filter((line) => {
    const entry = /^\d+; \d+ \d+ (?:EXTENSION - |COMMENT - EXTENSION )(\S+)/.exec(line)
    return !(entry && created.has(entry[1]!.replace(/^"|"$/g, "")))
  })
  const listFile = path.join(work, "restore.list")
  await writeFile(listFile, keep.join("\n"), { mode: 0o600 })
  return listFile
}

/** The most placeholder roles one backup may ask for. */
export const MAX_PLACEHOLDER_ROLES = 200

/** Names PostgreSQL treats specially in a role list: never created. */
const ROLE_KEYWORDS = new Set(["public", "current_user", "session_user", "current_role"])

/** Role names in `CREATE POLICY ... TO a, "b"` statements of a schema script. */
export function policyRoles(sql: string): string[] {
  const roles = new Set<string>()
  for (const match of sql.matchAll(/^CREATE POLICY [\s\S]*?;$/gm)) {
    const to = /\sTO\s+((?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*)(?:\s*,\s*(?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*))*)/.exec(match[0])
    if (!to) continue
    for (const part of to[1]!.matchAll(/"((?:[^"]|"")+)"|([A-Za-z_][A-Za-z0-9_$]*)/g)) {
      const name = part[1] !== undefined ? part[1].replace(/""/g, '"') : part[2]!.toLowerCase()
      if (!ROLE_KEYWORDS.has(name.toLowerCase()) && !name.startsWith("pg_")) roles.add(name)
    }
  }
  return [...roles].sort()
}

/**
 * On the throwaway server only: creates, as NOLOGIN roles with no privileges, every role the
 * backup's policies name that the server does not have. Owners and grants are not restored
 * (--no-owner --no-acl), so policies are what would otherwise fail on a missing role.
 */
async function createPlaceholderRoles(server: ThrowawayServer, pgRestore: string, backup: string, listFile: string, deadline: () => number): Promise<string[]> {
  const script = await run(pgRestore, ["--schema-only", "--no-owner", "--no-acl", "--use-list", listFile, "--file", "-", backup], { timeoutMs: deadline() })
  if (interruptedBy) throw interruptFailure()
  if (script.code !== 0) return []
  const wanted = policyRoles(script.stdout)
  if (wanted.length === 0) return []
  if (wanted.length > MAX_PLACEHOLDER_ROLES) throw new RestoreCheckFailure("restore_missing_role", `The backup's policies name ${wanted.length} roles; the check creates at most ${MAX_PLACEHOLDER_ROLES} placeholders.`)
  const admin = server.client("postgres", deadline(), "postgres")
  await admin.connect()
  const created: string[] = []
  try {
    for (const name of wanted) {
      const exists = await admin.query("select 1 from pg_roles where rolname = $1", [name])
      if (exists.rowCount) continue
      await admin.query(`create role "${name.replace(/"/g, '""')}" nologin nosuperuser nocreatedb nocreaterole noreplication nobypassrls noinherit`)
      created.push(name)
    }
  } finally {
    await admin.end().catch(() => undefined)
  }
  return created
}

// --- The run --------------------------------------------------------------------------------------

export async function runRestoreCheck(options: RestoreCheckOptions): Promise<RestoreCheckReport> {
  const now = options.now ?? (() => new Date())
  const log = options.log ?? (() => undefined)
  const startedAt = now()
  const end = startedAt.getTime() + options.timeoutMs
  const deadline = () => {
    if (interruptedBy) throw interruptFailure()
    const left = end - Date.now()
    if (left <= 0) throw new RestoreCheckFailure("timeout", "The run passed timeout-minutes.")
    return left
  }
  const notExercised: string[] = []
  const warnings: string[] = []
  const tables: TableResult[] = []
  let objects: RestoreCheckReport["objects"] = null
  let extensions: string[] = []
  let placeholderRoles: string[] = []
  let backup: RestoreCheckReport["backup"] = null
  let restoreSeconds: number | null = null
  let server: ThrowawayServer | null = null
  let failure: RestoreCheckReport["failure"] = null
  let shortSocketDir: string | null = null
  let restored = false

  await mkdir(options.tempRoot, { recursive: true })
  const work = await mkdtemp(path.join(options.tempRoot, "kryptlox-restore-check-"))
  await chmod(work, 0o700)
  // Idempotent: the run's `finally` and interruptAll() share one promise.
  let cleaning: Promise<void> | null = null
  const cleanup = () =>
    (cleaning ??= (async () => {
      try {
        await server?.remove()
      } catch {
        // keep going: the files must still go
      }
      // The private copy of the backup and the server's files are plaintext data: never left behind.
      await rm(work, { recursive: true, force: true }).catch(() => undefined)
      if (shortSocketDir) await rm(shortSocketDir, { recursive: true, force: true }).catch(() => undefined)
    })())
  cleanups.add(cleanup)
  try {
    if (looksLikeConnectionString(options.dumpPath)) throw new RestoreCheckFailure("dump_unreadable", CONNECTION_REFUSAL)
    // 1. A private copy of the backup, hashed as copied.
    const copied = await copyBackup(options.dumpPath, work, options.maxDumpBytes)
    deadline()
    const pgRestore = resolvePgTool("pg_restore", { env: options.env })
    const header = await backupHeader(pgRestore, copied.path, deadline())
    backup = { format: copied.format, bytes: copied.bytes, sha256: copied.sha256, dumpedFrom: header.dumpedFrom }
    log(`backup: ${copied.format} format, ${copied.bytes} bytes, sha256 ${copied.sha256}, from PostgreSQL ${header.dumpedFrom}`)

    // 2. The throwaway server, at least the backup's major version.
    if (options.postgresMajor !== undefined && options.postgresMajor < header.major) {
      throw new RestoreCheckFailure("target_too_old", `postgres-major ${options.postgresMajor} is older than the backup's PostgreSQL ${header.major}.`)
    }
    // A Unix socket path is limited to about 100 bytes; a long temp root gets a short socket dir,
    // inside a private directory of its own.
    let socketDir = path.join(work, "sock")
    if (path.join(socketDir, ".s.PGSQL.5432").length > 100) {
      shortSocketDir = await mkdtemp(path.join(os.tmpdir(), "rc-"))
      socketDir = path.join(shortSocketDir, "s")
    }
    await mkdir(socketDir, { mode: 0o700 })
    const dataDir = path.join(work, "data")
    await mkdir(dataDir, { mode: 0o700 })
    server = chooseServer(options, header.major, socketDir, dataDir)
    await server.start(deadline, log)
    deadline()

    // 3. Restore: one transaction, stop at the first error, no owners or grants, as a role that is
    //    not a superuser.
    const admin = server.client("postgres", deadline(), "postgres")
    await admin.connect()
    try {
      server.serverVersion = (await admin.query<{ v: string }>("select current_setting('server_version') as v")).rows[0]!.v
      const targetMajor = Number(/^(\d+)/.exec(server.serverVersion)?.[1] ?? 0)
      if (targetMajor < header.major) throw new RestoreCheckFailure("target_too_old", `The throwaway server runs PostgreSQL ${targetMajor}, older than the backup's ${header.major}.`)
      await admin.query(`create role ${RESTORE_ROLE} login nosuperuser nocreatedb nocreaterole noreplication nobypassrls`)
      await admin.query(`create database ${RESTORE_DB} owner ${RESTORE_ROLE}`)
    } finally {
      await admin.end().catch(() => undefined)
    }
    const listFile = await prepareExtensions(server, pgRestore, copied.path, work, deadline, notExercised)
    placeholderRoles = await createPlaceholderRoles(server, pgRestore, copied.path, listFile, deadline)
    if (placeholderRoles.length > 0) {
      log(`created placeholder roles: ${placeholderRoles.join(", ")} (on the throwaway server only: NOLOGIN, no privileges)`)
      notExercised.push(`The backup's policies name roles a fresh server does not have; they were created on the throwaway server as placeholders with no login and no privileges: ${placeholderRoles.join(", ")}. What those roles may do was not checked.`)
    }
    log(`restoring the backup into the throwaway server as ${RESTORE_ROLE} (not a superuser)`)
    const restoreStarted = Date.now()
    const result = await run(
      pgRestore,
      ["--exit-on-error", "--single-transaction", "--no-owner", "--no-acl", "--no-password", "--host", server.socketDir, "--username", RESTORE_ROLE, "--dbname", RESTORE_DB, "--use-list", listFile, copied.path],
      { timeoutMs: deadline() },
    )
    restoreSeconds = Math.round((Date.now() - restoreStarted) / 100) / 10
    deadline()
    if (result.code !== 0) throw classifyRestoreError(result.stderr)
    log(`restored in ${restoreSeconds} s`)
    restored = true

    // 4. Count what was restored.
    const check = server.client(RESTORE_DB, deadline())
    await check.connect()
    try {
      await options.testHooks?.afterRestore?.(check, { kind: server.kind, container: server.container, socketDir: server.socketDir })
      const inventory = await readInventory(check, options.excludeSchemas)
      // The restore role owns every table, so FORCE ROW LEVEL SECURITY would hide rows from the
      // counts. The inventory above has recorded it; lift it on this throwaway copy.
      for (const row of (await check.query<{ t: string }>(
        "select format('%I.%I', n.nspname, c.relname) as t from pg_class c join pg_namespace n on n.oid = c.relnamespace where c.relforcerowsecurity",
      )).rows) {
        await check.query(`alter table ${row.t} no force row level security`)
      }
      for (const table of inventory.tables) {
        deadline()
        tables.push({ schema: table.schema, name: table.name, rows: await countRows(check, table) })
      }
      objects = Object.fromEntries(OBJECT_KINDS.map((kind) => [kind, inventory.objects[kind].length])) as Record<ObjectKind, number>
      extensions = inventory.extensions
      if (tables.length === 0) warnings.push("The restored copy has no tables. If you expected some, check the pg_dump command that made this backup.")
      else if (tables.every((table) => table.rows === 0)) warnings.push("Every restored table is empty. If you expected rows, check that pg_dump was not run with --schema-only.")
    } finally {
      await check.end().catch(() => undefined)
    }
    notExercised.push("Your live database was not compared: the check restores the backup file and counts what it restored. It does not show that the backup matches your database today.")
    notExercised.push("Owners and grants were not restored (--no-owner --no-acl), so role privileges were not checked.")
    if (options.excludeSchemas.length > 0) notExercised.push(`Schemas left out of the counts: ${options.excludeSchemas.join(", ")}.`)
  } catch (error) {
    failure = interruptedBy
        ? { code: "interrupted", detail: interruptFailure().message }
        : error instanceof RestoreCheckFailure
          ? { code: error.code, detail: error.message }
          : { code: "restore_check_error", detail: redactError(error instanceof Error ? error.message : String(error)) }
  } finally {
    await cleanup()
    // After a signal, a second pass: a `docker run` killed mid-flight can still create its container
    // after the first removal. Both passes are idempotent.
    if (interruptedBy) {
      await server?.remove().catch(() => undefined)
      await rm(work, { recursive: true, force: true }).catch(() => undefined)
    }
    cleanups.delete(cleanup)
  }
  if (interruptedBy && !failure) failure = { code: "interrupted", detail: interruptFailure().message }
  // A run that stopped early says so: an empty list would read as "everything was checked".
  if (failure && !restored) notExercised.push(`The run stopped before the backup finished restoring (${failure.code}), so this report does not show that the backup restores.`)
  else if (failure) notExercised.push(`The run stopped after the restore (${failure.code}), so the counts may be incomplete.`)
  const finishedAt = now()
  return {
    format: REPORT_FORMAT,
    verifier: "self",
    label: REPORT_LABEL,
    scope: SCOPE_NOTE,
    result: failure ? "failed" : "passed",
    failure,
    context: options.context,
    startedAt: startedAt.toISOString(),
    finishedAt: finishedAt.toISOString(),
    durationSeconds: Math.round((finishedAt.getTime() - startedAt.getTime()) / 100) / 10,
    backup,
    excludedSchemas: options.excludeSchemas,
    target: { kind: server?.kind ?? null, image: server?.image ?? null, serverVersion: server?.serverVersion ?? null },
    restore: { durationSeconds: restoreSeconds },
    tables,
    objects,
    extensions,
    placeholderRoles,
    warnings,
    notExercised,
  }
}

// --- Rendering ------------------------------------------------------------------------------------

/**
 * What public output (a CI log, job summary or annotation) may show. CI output of a public
 * repository is public, and table names and row counts are your schema's metadata, so by default it
 * shows totals only; `detailed` (--detailed-summary) adds them. The JSON report always has them.
 */
export type RenderOptions = { detailed?: boolean }

function targetText(report: RestoreCheckReport): string {
  const version = report.target.serverVersion ? `PostgreSQL ${report.target.serverVersion}` : "PostgreSQL"
  if (report.target.kind === "docker") return `${version} in a throwaway container (${report.target.image}), no network`
  if (report.target.kind === "local") return `${version}, a throwaway local server with no TCP listener`
  return "no throwaway server was started"
}

const totalRows = (report: RestoreCheckReport) => report.tables.reduce((sum, table) => sum + table.rows, 0)

/** The plain-text report, for a terminal or any CI log. */
export function renderText(report: RestoreCheckReport, options: RenderOptions = {}): string {
  const lines: string[] = []
  lines.push(`Restore check ${report.result.toUpperCase()}. ${report.label}`)
  if (report.failure) {
    const next = nextStep(report.failure.code)
    lines.push(`  ${report.failure.code}: ${report.failure.detail}`, `  Next: ${next.fix}`, `  Docs: ${next.docs}`)
  }
  if (report.backup) lines.push(`  Backup:        ${report.backup.format} format, ${report.backup.bytes} bytes, sha256 ${report.backup.sha256}${report.backup.dumpedFrom ? `, from PostgreSQL ${report.backup.dumpedFrom}` : ""}`)
  lines.push(`  Restored into: ${targetText(report)}${report.target.kind ? ", removed after the run" : ""}`)
  if (report.restore.durationSeconds !== null) lines.push(`  Restore time:  ${report.restore.durationSeconds} s`)
  if (report.objects) lines.push(`  Restored:      ${report.tables.length} table(s), ${totalRows(report)} row(s), ${report.objects.index} index(es), ${report.objects.function} function(s)`)
  if (options.detailed) for (const table of report.tables.slice(0, 200)) lines.push(`    ${table.schema}.${table.name}: ${table.rows}`)
  if (report.placeholderRoles.length > 0) lines.push(`  Created placeholder roles: ${report.placeholderRoles.join(", ")} (throwaway server only, NOLOGIN, no privileges)`)
  for (const warning of report.warnings) lines.push(`  Warning: ${warning}`)
  lines.push("  Not checked:", ...report.notExercised.map((item) => `    - ${item}`))
  lines.push(`  ${SCOPE_NOTE}`)
  lines.push("  It ran on this machine; nothing was sent anywhere.")
  return lines.join("\n") + "\n"
}

const cell = (value: string | number | null) => (value === null ? "–" : String(value).replace(/\|/g, "\\|"))

/** A Markdown summary (the GitHub job summary, or --summary-markdown). */
export function renderSummary(report: RestoreCheckReport, options: RenderOptions = {}): string {
  const lines: string[] = []
  lines.push(`## ${report.result === "passed" ? "✅" : "❌"} Restore check ${report.result}`, "", `_${report.label}_`, "")
  if (report.failure) {
    const next = nextStep(report.failure.code)
    lines.push(`**${report.failure.code}**: ${report.failure.detail}`, "", `**Next:** ${next.fix} (${next.docs})`, "")
  }
  lines.push(`| | |`, `| --- | --- |`)
  if (report.backup) lines.push(`| Backup | ${report.backup.format} format, ${report.backup.bytes} bytes, SHA-256 \`${report.backup.sha256}\` |`)
  lines.push(`| Restored into | ${targetText(report)}${report.target.kind ? ", removed after the run" : ""} |`)
  if (report.restore.durationSeconds !== null) lines.push(`| Restore time | ${report.restore.durationSeconds} s |`)
  if (report.objects) lines.push(`| Restored | ${report.tables.length} table(s), ${totalRows(report)} row(s) |`)
  if (report.placeholderRoles.length > 0) lines.push(`| Created placeholder roles | ${report.placeholderRoles.map(cell).join(", ")} (throwaway server only, NOLOGIN, no privileges) |`)
  lines.push("")
  if (report.tables.length > 0 && options.detailed) {
    lines.push("<details><summary>Rows per table</summary>", "", "| Table | Rows |", "| --- | ---: |")
    for (const t of report.tables.slice(0, 500)) lines.push(`| \`${cell(`${t.schema}.${t.name}`)}\` | ${cell(t.rows)} |`)
    lines.push("", "</details>", "")
  }
  for (const warning of report.warnings) lines.push(`> ⚠️ ${warning}`)
  if (report.warnings.length > 0) lines.push("")
  lines.push("**Not checked:**", ...report.notExercised.map((item) => `- ${item}`), "")
  lines.push(`${SCOPE_NOTE} It ran on this machine; nothing was sent anywhere.`)
  return lines.join("\n") + "\n"
}
