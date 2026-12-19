import { readdirSync, statSync } from "node:fs"
import path from "node:path"

/**
 * The PostgreSQL client program to run (pg_restore).
 *
 * On Debian and Ubuntu, `pg_restore` on PATH is a `pg_wrapper` link whose version depends on the
 * environment, so it can be older than the pg_dump that made the backup ("unsupported version in
 * file header"). A newer pg_restore reads every older archive, so the newest installed one is
 * always right.
 *
 * Order: RESTORE_CHECK_PG_BINDIR (explicit), then the highest /usr/lib/postgresql/<major>/bin,
 * then the bare name on PATH.
 */
export function resolvePgTool(name: "pg_restore", options: { env?: NodeJS.ProcessEnv; debianRoot?: string } = {}): string {
  const env = options.env ?? process.env
  const explicit = env.RESTORE_CHECK_PG_BINDIR?.trim()
  if (explicit) return path.join(explicit, name)
  const root = options.debianRoot ?? "/usr/lib/postgresql"
  let majors: number[] = []
  try {
    majors = readdirSync(root)
      .filter((entry) => /^\d+$/.test(entry))
      .map(Number)
      .sort((a, b) => b - a)
  } catch {
    return name
  }
  for (const major of majors) {
    const candidate = path.join(root, String(major), "bin", name)
    try {
      if (statSync(candidate).isFile()) return candidate
    } catch {
      // not installed for this major
    }
  }
  return name
}
