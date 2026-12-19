/** Running the built CLI as a child process, and checking that a run left nothing behind. */
import { spawn, spawnSync, type ChildProcess } from "node:child_process"
import { existsSync, mkdirSync, readdirSync } from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

export const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "src", "cli.js")

export type CliRun = { code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }

/**
 * Which targets must run here. In the tool's own CI, RESTORE_CHECK_TEST_TARGETS=docker,local makes a
 * missing target a failure instead of a skip.
 */
export function requiredTargets(): string[] {
  return (process.env.RESTORE_CHECK_TEST_TARGETS ?? "").split(/[\s,]+/).filter(Boolean)
}

/** A work directory for one run: RUNNER_TEMP and TMPDIR both point inside it, so leftovers show. */
export function runDirs(base: string): { tempRoot: string; tmp: string } {
  const tempRoot = path.join(base, "runner-temp")
  const tmp = path.join(base, "tmp")
  mkdirSync(tempRoot, { recursive: true, mode: 0o755 })
  mkdirSync(tmp, { recursive: true, mode: 0o755 })
  return { tempRoot, tmp }
}

export function startCli(args: string[], options: { cwd: string; env: NodeJS.ProcessEnv }): ChildProcess {
  return spawn(process.execPath, [CLI, ...args], { cwd: options.cwd, env: options.env, stdio: ["ignore", "pipe", "pipe"] })
}

export function runCliProcess(args: string[], options: { cwd: string; env: NodeJS.ProcessEnv; timeoutMs?: number }): Promise<CliRun> {
  return new Promise((resolve) => {
    const child = startCli(args, options)
    let stdout = ""
    let stderr = ""
    child.stdout!.on("data", (d) => (stdout += d))
    child.stderr!.on("data", (d) => (stderr += d))
    const timer = setTimeout(() => child.kill("SIGKILL"), options.timeoutMs ?? 300_000)
    child.on("exit", (code, signal) => {
      clearTimeout(timer)
      resolve({ code, signal, stdout, stderr })
    })
  })
}

/** The environment of a run: PATH and the temp locations only, plus what the test adds. */
export function cliEnv(dirs: { tempRoot: string; tmp: string }, extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "/", RUNNER_TEMP: dirs.tempRoot, TMPDIR: dirs.tmp, ...extra }
  for (const name of ["DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "XDG_RUNTIME_DIR", "RESTORE_CHECK_PG_BINDIR"]) if (process.env[name] && !(name in extra)) env[name] = process.env[name]
  return env
}

/** Containers and volumes the tool labelled, still present. */
export function labelledDockerObjects(): string[] {
  if (spawnSync("docker", ["info"], { stdio: "ignore" }).status !== 0) return []
  const containers = spawnSync("docker", ["ps", "-aq", "--filter", "label=kryptlox.restore-check=1"], { encoding: "utf8" }).stdout.trim()
  const volumes = spawnSync("docker", ["volume", "ls", "-q", "--filter", "label=kryptlox.restore-check=1"], { encoding: "utf8" }).stdout.trim()
  return [...containers.split("\n"), ...volumes.split("\n")].filter(Boolean)
}

/** PostgreSQL server processes whose command line names this directory. */
export function serverProcessesUnder(dir: string): string[] {
  const out = spawnSync("pgrep", ["-af", dir], { encoding: "utf8" }).stdout ?? ""
  return out.split("\n").filter((line) => line && /postgres|initdb/.test(line) && !/pgrep/.test(line))
}

/** Asserts-ready: what a run left in its temp locations (should be nothing). */
export function leftovers(dirs: { tempRoot: string; tmp: string }): string[] {
  return [dirs.tempRoot, dirs.tmp].flatMap((dir) => (existsSync(dir) ? readdirSync(dir).map((name) => path.join(dir, name)) : []))
}

/** Local throwaway servers still running, from any run (their directories are named restore-check-srv-). */
export function throwawayServers(): string[] {
  const out = spawnSync("pgrep", ["-af", "restore-check-srv-"], { encoding: "utf8" }).stdout ?? ""
  return out.split("\n").filter((line) => line && !/pgrep/.test(line))
}
