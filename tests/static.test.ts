/**
 * Static guarantees, checked from the source itself:
 * - no telemetry, no update check, no network: src/ imports only an allow-list of modules (no http,
 *   https, net, dns, tls, dgram, http2, undici), never calls fetch, names no URL, and its only
 *   database connection is the throwaway server's Unix socket;
 * - no company domain names or IP addresses;
 * - ERRORS.md is exactly what errors.ts generates.
 */
import assert from "node:assert/strict"
import { readdirSync, readFileSync } from "node:fs"
import path from "node:path"
import { test } from "node:test"
import { fileURLToPath } from "node:url"
import { renderErrorsDoc } from "../src/errors.js"

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..")
const srcDir = path.join(root, "src")
const sources = readdirSync(srcDir)
  .filter((name) => name.endsWith(".ts"))
  .map((name) => ({ name, text: readFileSync(path.join(srcDir, name), "utf8") }))

const ALLOWED_IMPORTS = new Set([
  "node:child_process",
  "node:crypto",
  "node:fs",
  "node:fs/promises",
  "node:os",
  "node:path",
  "node:stream",
  "node:stream/promises",
  "node:url",
  "node:util",
  "pg",
])

test("src/ imports only local files, pg and an allow-list of node modules (no http, https, net, dns, tls)", () => {
  assert.ok(sources.length >= 8, "the sources were found")
  for (const { name, text } of sources) {
    for (const match of text.matchAll(/^\s*import\s[^"']*["']([^"']+)["']/gm)) {
      const spec = match[1]!
      assert.ok(spec.startsWith("./") || ALLOWED_IMPORTS.has(spec), `${name} imports ${spec}`)
    }
    assert.doesNotMatch(text, /\bimport\s*\(/, `${name}: no dynamic import`)
    assert.doesNotMatch(text, /\brequire\s*\(/, `${name}: no require`)
  }
})

test("src/ has no fetch, no URL, no socket or DNS API: no telemetry and no update check", () => {
  for (const { name, text } of sources) {
    assert.doesNotMatch(text, /\bfetch\s*\(/, `${name} calls fetch`)
    assert.doesNotMatch(text, /\bhttps?:\/\//i, `${name} names a URL`)
    assert.doesNotMatch(text, /\b(XMLHttpRequest|WebSocket|undici|createConnection|createServer|lookup\s*\(|resolve4|resolve6)\b/, `${name} uses a network API`)
  }
})

test("the only database connection is to the throwaway server's socket directory", () => {
  const core = sources.find((s) => s.name === "core.ts")!.text
  const clients = [...core.matchAll(/new pg\.Client\(/g)]
  assert.equal(clients.length, 1, "one place makes a pg client")
  assert.match(core, /function socketClient\(socketDir: string[\s\S]{0,200}if \(!path\.isAbsolute\(socketDir\)\) throw/)
  assert.match(core, /new pg\.Client\(\{ host: socketDir, user, database/)
  for (const { name, text } of sources) {
    if (name !== "core.ts") assert.doesNotMatch(text, /new\s+(pg\.)?(Client|Pool)\b|pg\.Pool\b|pg\.connect\b/, `${name} connects to a database`)
  }
})

test("the throwaway server never listens on TCP and the container has no network", () => {
  const core = sources.find((s) => s.name === "core.ts")!.text
  assert.match(core, /"--network", "none"/)
  assert.match(core, /"postgres", "-c", "listen_addresses="/)
  assert.match(core, /"-c", "listen_addresses=", "-c", `unix_socket_directories=\$\{this\.socketDir\}`/)
})

test("no company domain names or IP addresses in the tool", () => {
  const files = [...sources, ...["README.md", "action.yml", "Dockerfile", "entrypoint.sh", "package.json", "SECURITY.md", "CONTRIBUTING.md", ".github/workflows/ci.yml"].map((name) => ({ name, text: readFileSync(path.join(root, name), "utf8") }))]
  for (const { name, text } of files) {
    assert.doesNotMatch(text, /kryptlox\.(com|dev|io|app|net|cloud)\b/i, `${name} names a company domain`)
    assert.doesNotMatch(text, /\b(?:\d{1,3}\.){3}\d{1,3}\b/, `${name} holds an IP address`)
  }
})

test("ERRORS.md is generated from errors.ts (run npm run errors-doc after changing an error)", () => {
  assert.equal(readFileSync(path.join(root, "ERRORS.md"), "utf8"), renderErrorsDoc())
})
