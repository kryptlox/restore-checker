// Usage: node check-licences.mjs <install dir> <supplied texts dir>
//
// Fails unless the installed runtime packages under <install dir>/node_modules are exactly the
// lockfile's non-dev packages, at the lockfile's versions, and each has a licence text: its own
// LICENSE/COPYING file, or one supplied as <supplied texts dir>/<name>@<version>.LICENSE (scoped
// names use "__" for "/"). A supplied text is bound to one version, so an upgrade needs a fresh
// text, and a supplied text that no installed package uses also fails.
//
// The walk uses lstat and never follows links. Inside node_modules it refuses anything other than
// real package directories: symlinks, loose files, and dot-entries other than .bin (a directory)
// and .package-lock.json (a regular file). A licence must be a regular, non-empty file.
import { lstatSync, readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"

const [out, extra] = process.argv.slice(2)
if (!out || !extra) {
  console.error("usage: node check-licences.mjs <install dir> <supplied texts dir>")
  process.exit(2)
}

const problems = []
const lstat = (p) => {
  try { return lstatSync(p) } catch { return undefined }
}
const isRegularNonEmpty = (p) => {
  const s = lstat(p)
  return Boolean(s && s.isFile() && s.size > 0)
}

const lock = JSON.parse(readFileSync(join(out, "package-lock.json"), "utf8"))
const want = new Map(
  Object.entries(lock.packages).filter(([k, v]) => k && !v.dev).map(([k, v]) => [k, v.version]),
)
const have = new Set()

// dir is a node_modules directory; prefix is its key, e.g. "node_modules/" or "node_modules/a/node_modules/".
const walkModules = (dir, prefix) => {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    const s = lstat(p)
    const shown = `${prefix}${name}`
    if (!s) { problems.push(`cannot read: ${shown}`); continue }
    if (name === ".bin" && s.isDirectory() && !s.isSymbolicLink()) continue
    if (name === ".package-lock.json" && prefix === "node_modules/" && s.isFile()) continue
    if (name.startsWith(".")) { problems.push(`hidden entry in node_modules: ${shown}`); continue }
    if (s.isSymbolicLink()) { problems.push(`symlink in node_modules: ${shown}`); continue }
    if (!s.isDirectory()) { problems.push(`not a package directory: ${shown}`); continue }
    if (name.startsWith("@")) { walkScope(p, `${shown}/`); continue }
    addPackage(p, shown)
  }
}

const walkScope = (dir, prefix) => {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    const s = lstat(p)
    const shown = `${prefix}${name}`
    if (!s) { problems.push(`cannot read: ${shown}`); continue }
    if (name.startsWith(".")) { problems.push(`hidden entry in node_modules: ${shown}`); continue }
    if (s.isSymbolicLink()) { problems.push(`symlink in node_modules: ${shown}`); continue }
    if (!s.isDirectory()) { problems.push(`not a package directory: ${shown}`); continue }
    addPackage(p, shown)
  }
}

const addPackage = (dir, key) => {
  have.add(key)
  const nested = join(dir, "node_modules")
  const s = lstat(nested)
  if (!s) return
  if (s.isSymbolicLink() || !s.isDirectory()) { problems.push(`not a real node_modules directory: ${key}/node_modules`); return }
  walkModules(nested, `${key}/node_modules/`)
}

const top = join(out, "node_modules")
const topStat = lstat(top)
if (topStat && (topStat.isSymbolicLink() || !topStat.isDirectory())) problems.push("node_modules is not a real directory")
else if (topStat) walkModules(top, "node_modules/")

for (const k of want.keys()) if (!have.has(k)) problems.push(`in the lockfile but not installed: ${k}`)
for (const k of have) if (!want.has(k)) problems.push(`installed but not in the lockfile: ${k}`)

const used = new Set()
for (const [k, version] of want) {
  if (!have.has(k)) continue
  const name = k.slice(k.lastIndexOf("node_modules/") + "node_modules/".length)
  const dir = join(out, k)
  const manifest = join(dir, "package.json")
  if (!isRegularNonEmpty(manifest)) { problems.push(`no package.json: ${k}`); continue }
  const installed = JSON.parse(readFileSync(manifest, "utf8")).version
  if (installed !== version) { problems.push(`version ${installed} installed, lockfile says ${version}: ${k}`); continue }
  const own = readdirSync(dir).some((f) => /^(licen[cs]e|copying)/i.test(f) && isRegularNonEmpty(join(dir, f)))
  const suppliedName = `${name.replace("/", "__")}@${version}.LICENSE`
  const supplied = isRegularNonEmpty(join(extra, suppliedName))
  if (supplied) used.add(suppliedName)
  if (!own && !supplied) problems.push(`no licence text: ${name}@${version}`)
}

for (const f of readdirSync(extra)) {
  if (f.endsWith(".LICENSE") && !used.has(f)) problems.push(`supplied text matches no installed package: ${f}`)
}

if (problems.length) {
  for (const p of problems) console.error(p)
  process.exit(1)
}
console.log(`${want.size} runtime packages match the lockfile, each with a licence text`)
