/**
 * What the restore check reads from the restored copy: object names and table row counts. Nothing
 * here reads or reports row values.
 *
 * Objects that belong to an extension are left out (the extension recreates them), as are the
 * system schemas and the schemas left out with --exclude-schemas.
 */
import type pg from "pg"

export type TableRef = { schema: string; name: string }

export type Inventory = {
  serverVersion: string
  serverMajor: number
  /** schema.table → row count (tables and partitioned tables). */
  tables: TableRef[]
  /** Kind → sorted list of object identities (no values). */
  objects: Record<ObjectKind, string[]>
  extensions: string[]
}

export const OBJECT_KINDS = ["schema", "column", "index", "constraint", "sequence", "view", "materialized_view", "function", "policy", "trigger", "rls_enabled"] as const
export type ObjectKind = (typeof OBJECT_KINDS)[number]

const SYSTEM_SCHEMA_FILTER = `n.nspname not in ('pg_catalog', 'information_schema') and n.nspname not like 'pg\\_toast%' and n.nspname not like 'pg\\_temp\\_%'`

/** Not part of an extension (pg_depend deptype 'e'). */
const notExtensionMember = (catalog: string, oid: string) =>
  `not exists (select 1 from pg_depend d where d.classid = '${catalog}'::regclass and d.objid = ${oid} and d.deptype = 'e')`

/** Each query returns (kind, identity) rows for schemas not in $1. */
const OBJECT_QUERIES: string[] = [
  `select 'schema', n.nspname from pg_namespace n
    where ${SYSTEM_SCHEMA_FILTER} and n.nspname <> all($1) and ${notExtensionMember("pg_namespace", "n.oid")}`,
  `select 'column', format('%I.%I.%I %s%s', n.nspname, c.relname, a.attname, format_type(a.atttypid, a.atttypmod), case when a.attnotnull then ' not null' else '' end)
     from pg_attribute a join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace
    where a.attnum > 0 and not a.attisdropped and c.relkind in ('r', 'p', 'v', 'm', 'f')
      and ${SYSTEM_SCHEMA_FILTER} and n.nspname <> all($1) and ${notExtensionMember("pg_class", "c.oid")}`,
  `select case c.relkind when 'S' then 'sequence' when 'v' then 'view' when 'm' then 'materialized_view' else 'index' end,
          format('%I.%I', n.nspname, c.relname)
     from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where c.relkind in ('S', 'v', 'm', 'i', 'I')
      and ${SYSTEM_SCHEMA_FILTER} and n.nspname <> all($1) and ${notExtensionMember("pg_class", "c.oid")}
      and not (c.relkind in ('i', 'I') and exists (
        select 1 from pg_index x join pg_class t on t.oid = x.indrelid where x.indexrelid = c.oid
           and exists (select 1 from pg_depend d where d.classid = 'pg_class'::regclass and d.objid = t.oid and d.deptype = 'e')))`,
  `select 'constraint', format('%I.%I %s %s', n.nspname, coalesce(t.relname, ty.typname), co.conname, co.contype)
     from pg_constraint co join pg_namespace n on n.oid = co.connamespace
     left join pg_class t on t.oid = co.conrelid left join pg_type ty on ty.oid = co.contypid
    where ${SYSTEM_SCHEMA_FILTER} and n.nspname <> all($1) and ${notExtensionMember("pg_constraint", "co.oid")}
      and (t.oid is null or ${notExtensionMember("pg_class", "t.oid")})`,
  `select 'function', format('%I.%I(%s)', n.nspname, p.proname, pg_get_function_identity_arguments(p.oid))
     from pg_proc p join pg_namespace n on n.oid = p.pronamespace
    where ${SYSTEM_SCHEMA_FILTER} and n.nspname <> all($1) and ${notExtensionMember("pg_proc", "p.oid")}`,
  `select 'policy', format('%I.%I %I %s', n.nspname, c.relname, po.polname, po.polcmd)
     from pg_policy po join pg_class c on c.oid = po.polrelid join pg_namespace n on n.oid = c.relnamespace
    where ${SYSTEM_SCHEMA_FILTER} and n.nspname <> all($1)`,
  `select 'trigger', format('%I.%I %I', n.nspname, c.relname, tg.tgname)
     from pg_trigger tg join pg_class c on c.oid = tg.tgrelid join pg_namespace n on n.oid = c.relnamespace
    where not tg.tgisinternal and ${SYSTEM_SCHEMA_FILTER} and n.nspname <> all($1) and ${notExtensionMember("pg_class", "c.oid")}`,
  `select 'rls_enabled', format('%I.%I%s', n.nspname, c.relname, case when c.relforcerowsecurity then ' forced' else '' end)
     from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where c.relrowsecurity and ${SYSTEM_SCHEMA_FILTER} and n.nspname <> all($1)`,
]

export async function readInventory(client: pg.ClientBase, excludedSchemas: string[]): Promise<Inventory> {
  const version = await client.query<{ v: string; n: string }>("select current_setting('server_version') as v, current_setting('server_version_num') as n")
  const tables = await client.query<{ schema: string; name: string }>(
    `select n.nspname as schema, c.relname as name
       from pg_class c join pg_namespace n on n.oid = c.relnamespace
      where c.relkind in ('r', 'p') and ${SYSTEM_SCHEMA_FILTER} and n.nspname <> all($1) and ${notExtensionMember("pg_class", "c.oid")}
      order by 1, 2`,
    [excludedSchemas],
  )
  const objects = Object.fromEntries(OBJECT_KINDS.map((kind) => [kind, [] as string[]])) as Record<ObjectKind, string[]>
  for (const sql of OBJECT_QUERIES) {
    const rows = await client.query<{ kind: ObjectKind; id: string }>(`select kind, id from (${sql}) as o(kind, id)`, [excludedSchemas])
    for (const row of rows.rows) objects[row.kind].push(row.id)
  }
  for (const kind of OBJECT_KINDS) objects[kind].sort()
  const extensions = await client.query<{ e: string }>("select extname as e from pg_extension where extname <> 'plpgsql' order by 1")
  return {
    serverVersion: version.rows[0]!.v,
    serverMajor: Math.floor(Number(version.rows[0]!.n) / 10000),
    tables: tables.rows.map((row) => ({ schema: row.schema, name: row.name })),
    objects,
    extensions: extensions.rows.map((row) => row.e),
  }
}

export const tableKey = (table: TableRef) => `${table.schema}.${table.name}`

function quoted(client: pg.ClientBase, table: TableRef): string {
  return `${client.escapeIdentifier(table.schema)}.${client.escapeIdentifier(table.name)}`
}

export async function countRows(client: pg.ClientBase, table: TableRef): Promise<number> {
  const result = await client.query<{ n: string }>(`select count(*) as n from ${quoted(client, table)}`)
  return Number(result.rows[0]!.n)
}
