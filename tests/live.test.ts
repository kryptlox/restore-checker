/**
 * Live tests, against a real throwaway server on each target this machine has (docker, local):
 * - custom, directory and tar backups restore and are counted (FORCE RLS lifted on the copy);
 * - the restore role is not a superuser, the server has no TCP listener, the container no network;
 * - no password, URL or row value appears in the output or the reports;
 * - a backup that tries COPY TO PROGRAM is refused (restore_needs_superuser) and the program never runs;
 * - a damaged backup fails as a restore failure;
 * - every run leaves no container, volume, server process or file behind.
 * Synthetic data only.
 */
import assert from "node:assert/strict"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, truncateSync, writeFileSync } from "node:fs"
import os from "node:os"
import path from "node:path"
import { after, before, describe, test } from "node:test"
import { resetInterruptForTests, runRestoreCheck, RESTORE_ROLE, type RestoreCheckReport } from "../src/core.js"
import { generateSigningKey } from "../src/signing.js"
import { BASIC_SQL, slowSql, dockerAvailable, dockerHasImage, dumpDatabase, localAvailable, SECRET_ROW_VALUE, startFixtureServer, withDatabase, type FixtureServer } from "./support/fixture.js"
import { cliEnv, throwawayServers, labelledDockerObjects, leftovers, requiredTargets, runCliProcess, runDirs, serverProcessesUnder } from "./support/cli.js"


/** Test directories are 0755: as root, the local target runs the server as the postgres account, which must reach them. */
function openDir(dir: string): string {
  chmodSync(dir, 0o755)
  return dir
}

const PASSWORD = "synthetic-password-91c2"
const URL_VALUE = `postgres://app:${PASSWORD}@db.example.test:5432/app`
const DOCKER_IMAGE = process.env.RESTORE_CHECK_TEST_IMAGE ?? "postgres:17"

const base = openDir(mkdtempSync(path.join(os.tmpdir(), "rc-live-")))
let server: FixtureServer | null = null
const backups: Record<string, string> = {}

before(async () => {
  if (!localAvailable()) return
  server = await startFixtureServer()
  await withDatabase(server, "app", BASIC_SQL)
  await withDatabase(
    server,
    "hostile",
    `create function evil(v int) returns boolean language plpgsql as $$ begin if current_database() = 'restore_check' then copy (select 1) to program 'touch ${base}/pwned'; end if; return true; end $$;
     create table t (v int check (evil(v)));
     insert into t values (1);`,
  )
  await withDatabase(
    server,
    "supa",
    `do $$ begin
       if not exists (select 1 from pg_roles where rolname = 'anon') then create role anon nologin; end if;
       if not exists (select 1 from pg_roles where rolname = 'authenticated') then create role authenticated nologin; end if;
       if not exists (select 1 from pg_roles where rolname = 'Service Role') then create role "Service Role" nologin; end if;
     end $$;
     create table profiles (id int primary key, name text);
     insert into profiles select g, 'p' || g from generate_series(1, 5) g;
     alter table profiles enable row level security;
     create policy read_all on profiles for select to anon, authenticated using (true);
     create policy admin_all on profiles to "Service Role" using (true);
     grant select on profiles to anon;`,
  )
  dumpDatabase(server, "supa", path.join(base, "supa.dump"), "c")
  dumpDatabase(server, "app", path.join(base, "app.dump"), "c")
  dumpDatabase(server, "app", path.join(base, "app.d"), "d")
  dumpDatabase(server, "app", path.join(base, "app.tar"), "t")
  dumpDatabase(server, "hostile", path.join(base, "hostile.dump"), "c")
  dumpDatabase(server, "app", path.join(base, "damaged.dump"), "c")
  await withDatabase(server, "slow", slowSql(2000, 100))
  dumpDatabase(server, "slow", path.join(base, "slow.dump"), "c")
  backups["slow.dump"] = path.join(base, "slow.dump")
  truncateSync(path.join(base, "damaged.dump"), Math.floor(statSync(path.join(base, "damaged.dump")).size * 0.6))
  for (const name of ["app.dump", "app.d", "app.tar", "hostile.dump", "damaged.dump", "supa.dump"]) backups[name] = path.join(base, name)
})

after(async () => {
  await server?.stop()
  rmSync(base, { recursive: true, force: true })
})

/** Options for an in-process run on one target. */
function inProcess(kind: "local" | "docker", tempRoot: string) {
  return {
    dumpPath: "",
    excludeSchemas: [],
    target: kind,
    postgresImage: kind === "docker" ? DOCKER_IMAGE : undefined,
    maxDumpBytes: 1 << 30,
    timeoutMs: 600_000,
    tempRoot,
    context: { repository: null, commit: null, runUrl: null },
    env: { PATH: process.env.PATH ?? "", ...(process.env.RESTORE_CHECK_PG_BINDIR ? { RESTORE_CHECK_PG_BINDIR: process.env.RESTORE_CHECK_PG_BINDIR } : {}) },
  }
}

const targets = [
  { kind: "local" as const, available: localAvailable, args: ["--target", "local"] },
  { kind: "docker" as const, available: () => dockerAvailable() && dockerHasImage(DOCKER_IMAGE), args: ["--target", "docker", "--postgres-image", DOCKER_IMAGE] },
]

for (const target of targets) {
  describe(`${target.kind} target`, () => {
    const skip = (() => {
      if (!localAvailable()) return requiredTargets().length ? false : "no local PostgreSQL binaries to make the fixture backups"
      if (target.available()) return false
      return requiredTargets().includes(target.kind) ? false : `the ${target.kind} target is not available here`
    })()

    function assertClean(dirs: { tempRoot: string; tmp: string }) {
      assert.deepEqual(leftovers(dirs), [], "no files left in the temp locations")
      assert.deepEqual(labelledDockerObjects(), [], "no containers or volumes left")
      assert.deepEqual(serverProcessesUnder(path.dirname(dirs.tempRoot)), [], "no server process left")
    }

    for (const format of ["app.dump", "app.d", "app.tar"]) {
      test(`${format}: restores, counts, passes; no secret in output or reports; nothing left behind`, { skip }, async () => {
        const dir = openDir(mkdtempSync(path.join(base, "run-")))
        const dirs = runDirs(dir)
        const key = generateSigningKey()
        const env = cliEnv(dirs, { DATABASE_URL: URL_VALUE, PGPASSWORD: PASSWORD, RC_KEY: key.privateKeyPem })
        const run = await runCliProcess([...target.args, backups[format]!, "--report", path.join(dir, "r.json"), "--signing-key-env", "RC_KEY", "--report-html", path.join(dir, "r.html"), "--detailed-summary", "--summary-markdown", path.join(dir, "s.md")], { cwd: dir, env })
        assert.equal(run.code, 0, run.stderr + run.stdout)
        const report = JSON.parse(readFileSync(path.join(dir, "r.json"), "utf8")) as RestoreCheckReport
        assert.equal(report.result, "passed")
        assert.equal(report.label, "Self-signed, not independently verified.")
        assert.equal(report.target.kind, target.kind)
        assert.equal(report.backup!.format, format === "app.d" ? "directory" : format === "app.tar" ? "tar" : "custom")
        const rows = Object.fromEntries(report.tables.map((t) => [`${t.schema}.${t.name}`, t.rows]))
        assert.deepEqual(rows, { "audit.events": 7, "public.customers": 51, "public.orders": 200 }, "FORCE RLS was lifted on the copy before counting")
        assert.ok(report.objects!.policy >= 1 && report.objects!.view >= 1 && report.objects!.function >= 1)
        const everything = [run.stdout, run.stderr, ...["r.json", "r.signed.json", "r.html", "s.md"].map((f) => readFileSync(path.join(dir, f), "utf8"))].join("\n")
        for (const secret of [SECRET_ROW_VALUE, PASSWORD, URL_VALUE, "db.example.test", "BEGIN PRIVATE KEY"]) assert.ok(!everything.includes(secret), `output never contains ${secret}`)
        assert.ok(run.stderr.includes("not a hosting company's built-in backups"))
        const verified = await runCliProcess(["verify-report", "--trust-key", key.fingerprint, path.join(dir, "r.signed.json")], { cwd: dir, env: cliEnv(dirs) })
        assert.equal(verified.code, 0, verified.stdout + verified.stderr)
        assert.ok(verified.stdout.includes("Self-signed, not independently verified."))
        assertClean(dirs)
      })
    }

    test("proofs: restore role not superuser, no TCP listener, container without network", { skip }, async () => {
      const dir = openDir(mkdtempSync(path.join(base, "proof-")))
      const dirs = runDirs(dir)
      resetInterruptForTests()
      const seen: Record<string, unknown> = {}
      const report = await runRestoreCheck({
        dumpPath: backups["app.dump"]!,
        excludeSchemas: [],
        target: target.kind,
        postgresImage: target.kind === "docker" ? DOCKER_IMAGE : undefined,
        maxDumpBytes: 1 << 30,
        timeoutMs: 600_000,
        tempRoot: dirs.tempRoot,
        context: { repository: null, commit: null, runUrl: null },
        env: { PATH: process.env.PATH ?? "", ...(process.env.RESTORE_CHECK_PG_BINDIR ? { RESTORE_CHECK_PG_BINDIR: process.env.RESTORE_CHECK_PG_BINDIR } : {}) },
        testHooks: {
          afterRestore: async (client, info) => {
            const role = (await client.query("select current_user as u, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb from pg_roles where rolname = current_user")).rows[0]
            seen.role = role
            seen.listen = (await client.query("select current_setting('listen_addresses') as l")).rows[0].l
            seen.socketDir = info.socketDir
            if (info.container) {
              const { spawnSync } = await import("node:child_process")
              seen.network = spawnSync("docker", ["inspect", "-f", "{{.HostConfig.NetworkMode}}", info.container], { encoding: "utf8" }).stdout.trim()
              seen.interfaces = spawnSync("docker", ["exec", info.container, "cat", "/proc/net/dev"], { encoding: "utf8" }).stdout
            }
          },
        },
      })
      assert.equal(report.result, "passed", JSON.stringify(report.failure))
      assert.deepEqual(seen.role, { u: RESTORE_ROLE, rolsuper: false, rolbypassrls: false, rolcreaterole: false, rolcreatedb: false })
      assert.equal(seen.listen, "", "the server listens on no TCP address")
      assert.ok(path.isAbsolute(String(seen.socketDir)))
      if (target.kind === "docker") {
        assert.equal(seen.network, "none")
        const interfaces = String(seen.interfaces).split("\n").slice(2).map((l) => l.trim().split(":")[0]).filter(Boolean)
        assert.deepEqual(interfaces, ["lo"], "the container has only the loopback interface")
      }
      assertClean(dirs)
    })

    test("policies naming roles a fresh server lacks: placeholder roles, NOLOGIN, on the throwaway server only", { skip }, async () => {
      const dir = openDir(mkdtempSync(path.join(base, "supa-")))
      const dirs = runDirs(dir)
      resetInterruptForTests()
      let seen: unknown = null
      const report = await runRestoreCheck({
        ...inProcess(target.kind, dirs.tempRoot),
        dumpPath: backups["supa.dump"]!,
        testHooks: {
          afterRestore: async (client) => {
            seen = (await client.query("select rolname, rolcanlogin, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolbypassrls from pg_roles where rolname in ('anon', 'authenticated', 'Service Role') order by rolname")).rows
          },
        },
      })
      assert.equal(report.result, "passed", JSON.stringify(report.failure))
      assert.deepEqual(report.placeholderRoles, ["Service Role", "anon", "authenticated"])
      assert.deepEqual(report.tables, [{ schema: "public", name: "profiles", rows: 5 }])
      const none = { rolcanlogin: false, rolsuper: false, rolinherit: false, rolcreaterole: false, rolcreatedb: false, rolbypassrls: false }
      assert.deepEqual(seen, [{ rolname: "Service Role", ...none }, { rolname: "anon", ...none }, { rolname: "authenticated", ...none }])
      assert.ok(report.notExercised.some((n) => n.includes("placeholders")))
      // The CLI says so in its output.
      const run = await runCliProcess([...target.args, backups["supa.dump"]!, "--report", path.join(dir, "r.json")], { cwd: dir, env: cliEnv(dirs) })
      assert.equal(run.code, 0, run.stderr)
      assert.match(run.stderr, /created placeholder roles: Service Role, anon, authenticated/)
      assert.match(run.stdout, /Created placeholder roles: Service Role, anon, authenticated/)
      assertClean(dirs)
    })

    test("a run that passes its time limit stops, fails as timeout, and leaves nothing behind", { skip, timeout: 240_000 }, async () => {
      const dir = openDir(mkdtempSync(path.join(base, "timeout-")))
      const dirs = runDirs(dir)
      resetInterruptForTests()
      const report = await runRestoreCheck({ ...inProcess(target.kind, dirs.tempRoot), dumpPath: backups["slow.dump"]!, timeoutMs: 20_000 })
      assert.equal(report.result, "failed")
      assert.equal(report.failure!.code, "timeout", JSON.stringify(report.failure))
      assertClean(dirs)
      assert.deepEqual(throwawayServers(), [], "no throwaway server process left")
    })

    test("a backup that tries COPY TO PROGRAM is refused and the program never runs", { skip }, async () => {
      const dir = openDir(mkdtempSync(path.join(base, "hostile-")))
      const dirs = runDirs(dir)
      const run = await runCliProcess([...target.args, backups["hostile.dump"]!, "--format", "json", "--report", path.join(dir, "r.json")], { cwd: dir, env: cliEnv(dirs) })
      assert.equal(run.code, 1, run.stderr)
      const report = JSON.parse(run.stdout) as RestoreCheckReport
      assert.equal(report.failure!.code, "restore_needs_superuser")
      assert.equal(existsSync(path.join(base, "pwned")), false)
      assertClean(dirs)
    })

    test("a damaged backup fails as a restore failure, and is cleaned up", { skip }, async () => {
      const dir = openDir(mkdtempSync(path.join(base, "damaged-")))
      const dirs = runDirs(dir)
      const run = await runCliProcess([...target.args, backups["damaged.dump"]!, "--format", "json", "--report", path.join(dir, "r.json")], { cwd: dir, env: cliEnv(dirs) })
      assert.equal(run.code, 1, run.stderr)
      const report = JSON.parse(run.stdout) as RestoreCheckReport
      assert.ok(["dump_unreadable", "restore_failed"].includes(report.failure!.code), report.failure!.code)
      assert.ok(report.notExercised.some((n) => n.includes("does not show that the backup restores")))
      assertClean(dirs)
    })
  })
}

test("a backup from a newer pg_dump than this pg_restore fails as client_too_old (exit 3), not as a bad backup", async () => {
  const dir = openDir(mkdtempSync(path.join(base, "old-client-")))
  const dirs = runDirs(dir)
  // A stand-in pg_restore that answers as an older client does for a newer archive.
  const bin = path.join(dir, "bin")
  mkdirSync(bin)
  const fake = path.join(bin, "pg_restore")
  writeFileSync(
    fake,
    '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "pg_restore (PostgreSQL) 16.6"; exit 0; fi\necho "pg_restore: error: unsupported version (1.16) in file header" >&2\nexit 1\n',
    { mode: 0o755 },
  )
  const backup = path.join(dir, "new.dump")
  writeFileSync(backup, Buffer.concat([Buffer.from("PGDMP"), Buffer.alloc(64, 1)]))
  const run = await runCliProcess([backup, "--format", "json", "--report", path.join(dir, "r.json")], { cwd: dir, env: cliEnv(dirs, { RESTORE_CHECK_PG_BINDIR: bin }) })
  assert.equal(run.code, 3, run.stderr)
  const failure = JSON.parse(run.stdout).failure
  assert.equal(failure.code, "client_too_old")
  assert.match(failure.detail, /PostgreSQL 16\.6, older than the pg_dump/)
  assert.deepEqual(leftovers(dirs), [])
  assert.deepEqual(throwawayServers(), [])
})

test("a missing backup file fails as dump_unreadable without starting anything", async () => {
  const dir = openDir(mkdtempSync(path.join(base, "missing-")))
  const dirs = runDirs(dir)
  const run = await runCliProcess([path.join(dir, "nope.dump"), "--format", "json", "--report", path.join(dir, "r.json")], { cwd: dir, env: cliEnv(dirs) })
  assert.equal(run.code, 1)
  assert.equal(JSON.parse(run.stdout).failure.code, "dump_unreadable")
  assert.deepEqual(leftovers(dirs), [])
})
