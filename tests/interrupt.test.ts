/**
 * Stopping the check mid-restore with SIGINT, SIGTERM or SIGHUP, on each target: the CLI removes
 * the throwaway server, its container and volume, and the private copy of the backup, writes an
 * "interrupted" report, and exits with 128 + the signal number. Nothing is left behind: no
 * container, no volume, no server process, no file in the temp locations.
 */
import assert from "node:assert/strict"
import { chmodSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import os from "node:os"
import path from "node:path"
import { after, before, describe, test } from "node:test"
import { dockerAvailable, dockerHasImage, dumpDatabase, localAvailable, slowSql, startFixtureServer, withDatabase, type FixtureServer } from "./support/fixture.js"
import { cliEnv, labelledDockerObjects, leftovers, requiredTargets, runDirs, serverProcessesUnder, startCli } from "./support/cli.js"


/** Test directories are 0755: as root, the local target runs the server as the postgres account, which must reach them. */
function openDir(dir: string): string {
  chmodSync(dir, 0o755)
  return dir
}

const DOCKER_IMAGE = process.env.RESTORE_CHECK_TEST_IMAGE ?? "postgres:17"
const SIGNALS = [
  { signal: "SIGINT" as const, exit: 130 },
  { signal: "SIGTERM" as const, exit: 143 },
  { signal: "SIGHUP" as const, exit: 129 },
]

const base = openDir(mkdtempSync(path.join(os.tmpdir(), "rc-interrupt-")))
let server: FixtureServer | null = null
const slowDump = path.join(base, "slow.dump")

before(async () => {
  if (!localAvailable()) return
  server = await startFixtureServer()
  // 600 rows at 100 ms each: the restore takes a minute, so the signal always lands mid-restore.
  await withDatabase(server, "slow", slowSql(600, 100))
  dumpDatabase(server, "slow", slowDump, "c")
})

after(async () => {
  await server?.stop()
  rmSync(base, { recursive: true, force: true })
})

const targets = [
  { kind: "local" as const, available: localAvailable, args: ["--target", "local"] },
  { kind: "docker" as const, available: () => dockerAvailable() && dockerHasImage(DOCKER_IMAGE), args: ["--target", "docker", "--postgres-image", DOCKER_IMAGE] },
]

for (const target of targets) {
  describe(`${target.kind} target, killed mid-restore`, () => {
    const skip = (() => {
      if (!localAvailable()) return requiredTargets().length ? false : "no local PostgreSQL binaries to make the fixture backup"
      if (target.available()) return false
      return requiredTargets().includes(target.kind) ? false : `the ${target.kind} target is not available here`
    })()
    for (const { signal, exit } of SIGNALS) {
      test(`${signal}: cleans up everything and exits ${exit}`, { skip, timeout: 240_000 }, async () => {
        const dir = openDir(mkdtempSync(path.join(base, `${target.kind}-${signal}-`)))
        const dirs = runDirs(dir)
        const report = path.join(dir, "r.json")
        const child = startCli([...target.args, slowDump, "--report", report, "--format", "json"], { cwd: dir, env: cliEnv(dirs) })
        let stderr = ""
        let stdout = ""
        child.stdout!.on("data", (d) => (stdout += d))
        const restoring = new Promise<void>((resolve, reject) => {
          child.stderr!.on("data", (d) => {
            stderr += d
            if (/restoring the backup/.test(stderr)) resolve()
          })
          child.on("exit", () => reject(new Error(`exited before the restore started: ${stderr}`)))
        })
        const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => child.on("exit", (code, sig) => resolve({ code, signal: sig })))
        await restoring
        // Let pg_restore get into the data.
        await new Promise((r) => setTimeout(r, 1500))
        assert.ok(serverProcessesUnder(dir).length > 0 || labelledDockerObjects().length > 0, "the throwaway server is running before the signal")
        child.kill(signal)
        const result = await exited
        assert.equal(result.code, exit, stderr)
        assert.match(stderr, new RegExp(`${signal} received`))
        const written = JSON.parse(readFileSync(report, "utf8"))
        assert.equal(written.result, "failed")
        assert.equal(written.failure.code, "interrupted")
        assert.equal(JSON.parse(stdout).failure.code, "interrupted")
        assert.deepEqual(labelledDockerObjects(), [], "no container or volume left")
        assert.deepEqual(serverProcessesUnder(dir), [], "no server process left")
        assert.deepEqual(leftovers(dirs), [], "no file left: the copy of the backup and the server's files are gone")
      })
    }
  })
}
