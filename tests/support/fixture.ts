/**
 * Test fixtures: synthetic backups made with the tests' own throwaway PostgreSQL server (local
 * server binaries, socket only), and helpers to see whether the docker or local targets can run here.
 * Synthetic data only.
 */
import { spawn, spawnSync, type ChildProcess } from "node:child_process"
import { chmodSync, chownSync, existsSync, mkdtempSync, rmSync } from "node:fs"
import os from "node:os"
import path from "node:path"
import pg from "pg"
import { findServerBinaries } from "../../src/core.js"

/** A row value no log or report may ever contain. */
export const SECRET_ROW_VALUE = "synthetic-secret-row-value-7f3a9c"

export function dockerAvailable(): boolean {
  return spawnSync("docker", ["info", "--format", "{{.ServerVersion}}"], { stdio: "ignore", timeout: 15_000 }).status === 0
}

export function dockerHasImage(image: string): boolean {
  return spawnSync("docker", ["image", "inspect", image], { stdio: "ignore", timeout: 15_000 }).status === 0
}

export function postgresAccount(): { uid: number; gid: number } | null {
  const u = spawnSync("id", ["-u", "postgres"], { encoding: "utf8" })
  const g = spawnSync("id", ["-g", "postgres"], { encoding: "utf8" })
  return u.status === 0 && g.status === 0 ? { uid: Number(u.stdout.trim()), gid: Number(g.stdout.trim()) } : null
}

/** Whether the local target can run here: server binaries, and as root a postgres account. */
export function localAvailable(): boolean {
  const found = findServerBinaries({ env: process.env })
  return !!found && (process.getuid?.() !== 0 || !!postgresAccount())
}

export type FixtureServer = { socketDir: string; binDir: string; client: (db?: string) => pg.Client; stop: () => Promise<void> }

/** A socket-only PostgreSQL server for making fixture backups. */
export async function startFixtureServer(): Promise<FixtureServer> {
  const found = findServerBinaries({ env: process.env })
  if (!found) throw new Error("no local PostgreSQL server binaries")
  const root = mkdtempSync(path.join(os.tmpdir(), "rc-fixture-"))
  const data = path.join(root, "data")
  const socketDir = path.join(root, "sock")
  const runAs = process.getuid?.() === 0 ? postgresAccount() : null
  for (const dir of [root]) chmodSync(dir, 0o700)
  spawnSync("mkdir", ["-p", data, socketDir])
  if (runAs) for (const dir of [root, data, socketDir]) chownSync(dir, runAs.uid, runAs.gid)
  const ids = runAs ? { uid: runAs.uid, gid: runAs.gid } : {}
  const env = { PATH: process.env.PATH ?? "", LANG: "C.UTF-8", LC_ALL: "C.UTF-8" }
  const init = spawnSync(path.join(found.binDir, "initdb"), ["-D", path.join(data, "pg"), "-U", "postgres", "--auth=trust", "--encoding=UTF8", "--no-instructions"], { env, cwd: root, stdio: "ignore", ...ids })
  if (init.status !== 0) throw new Error("fixture initdb failed")
  const child: ChildProcess = spawn(path.join(found.binDir, "postgres"), ["-D", path.join(data, "pg"), "-c", "listen_addresses=", "-c", `unix_socket_directories=${socketDir}`, "-c", "fsync=off"], { env, cwd: root, stdio: "ignore", ...ids })
  const client = (db = "postgres") => new pg.Client({ host: socketDir, user: "postgres", database: db })
  for (let i = 0; i < 100; i++) {
    const probe = client()
    try {
      await probe.connect()
      await probe.end()
      break
    } catch {
      await probe.end().catch(() => undefined)
      await new Promise((r) => setTimeout(r, 200))
    }
  }
  return {
    socketDir,
    binDir: found.binDir,
    client,
    stop: async () => {
      if (child.exitCode === null) {
        const gone = new Promise((r) => child.once("exit", r))
        child.kill("SIGINT")
        await gone
      }
      rmSync(root, { recursive: true, force: true })
    },
  }
}

/** Runs SQL in a fresh database of the fixture server, as its superuser. */
export async function withDatabase(server: FixtureServer, name: string, sql: string): Promise<void> {
  const admin = server.client()
  await admin.connect()
  await admin.query(`drop database if exists ${name}`)
  await admin.query(`create database ${name}`)
  await admin.end()
  const db = server.client(name)
  await db.connect()
  try {
    await db.query(sql)
  } finally {
    await db.end()
  }
}

/** pg_dump of one fixture database, in the given format, to `out`. */
export function dumpDatabase(server: FixtureServer, name: string, out: string, format: "c" | "d" | "t" | "p" = "c"): void {
  const dumped = spawnSync(path.join(server.binDir, "pg_dump"), [`-F${format}`, "--no-password", "-h", server.socketDir, "-U", "postgres", "-f", out, name], { env: { PATH: process.env.PATH ?? "" }, encoding: "utf8" })
  if (dumped.status !== 0) throw new Error(`fixture pg_dump failed: ${dumped.stderr}`)
  if (!existsSync(out)) throw new Error("fixture pg_dump wrote nothing")
}

/** The fixture's schema: tables, an index, a view, a function, a policy with FORCE RLS, and a secret row. */
export const BASIC_SQL = `
create table customers (id serial primary key, email text not null unique, note text);
create table orders (id serial primary key, customer_id int references customers(id), total numeric(10,2) check (total >= 0));
create index orders_customer on orders(customer_id);
insert into customers (email, note) select 'user' || g || '@example.test', 'n' || g from generate_series(1, 50) g;
insert into customers (email, note) values ('secret@example.test', '${SECRET_ROW_VALUE}');
insert into orders (customer_id, total) select (g % 50) + 1, g from generate_series(1, 200) g;
create view big_orders as select * from orders where total > 100;
create function order_count() returns bigint language sql as 'select count(*) from orders';
alter table orders enable row level security;
alter table orders force row level security;
create policy orders_none on orders using (false);
create schema audit;
create table audit.events (id int);
insert into audit.events select generate_series(1, 7);
`

/**
 * `count` rows whose check constraint sleeps `sleepMs` each, but only in the check's restore
 * database (named restore_check), so making the fixture is fast and restoring it takes a while.
 */
export function slowSql(count: number, sleepMs: number): string {
  return `
create function slow_ok(v int) returns boolean language plpgsql immutable as $$ begin if current_database() = 'restore_check' then perform pg_sleep(${sleepMs / 1000}); end if; return true; end $$;
create table slow (v int check (slow_ok(v)));
insert into slow select generate_series(1, ${count});
`
}

/** A private temp dir for one test. */
export function tempDir(prefix = "rc-test-"): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix))
  chmodSync(dir, 0o755)
  return dir
}
