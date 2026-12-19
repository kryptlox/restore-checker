/**
 * Unit tests: options, the refusal of connection strings, redaction, the self-signed label, the
 * container arguments, signing, the offline verifier and the report schema. No database needed.
 */
import assert from "node:assert/strict"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import os from "node:os"
import path from "node:path"
import { test } from "node:test"
import { fileURLToPath } from "node:url"
import { connectionAttempt, KEYGEN_USAGE, parseCli, runCli, USAGE, UsageError } from "../src/cli.js"
import {
  CONNECTION_REFUSAL,
  dockerHelperArgs,
  dockerServerArgs,
  isRootlessDocker,
  EXTENSION_ALLOW_LIST,
  looksLikeConnectionString,
  policyRoles,
  redactError,
  renderSummary,
  renderText,
  REPORT_FORMAT,
  REPORT_LABEL,
  SCOPE_NOTE,
  unreachableAncestor,
  type RestoreCheckReport,
} from "../src/core.js"
import { ERRORS, errorJson, exitCodeFor } from "../src/errors.js"
import { generateSigningKey, planChain, renderSignedHtml, signReport, takeSigningKey, SigningRefusal } from "../src/signing.js"
import { SELF_REPORT_FORMAT, SELF_REPORT_LABEL, SIGNED_REPORT_STATEMENT, verifySignedChain, verifySignedReport, type SignedRestoreReport } from "../src/verify-signed.js"
import { verifyReportFile } from "../src/verify-report.js"

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..")

function sampleReport(overrides: Partial<RestoreCheckReport> = {}): RestoreCheckReport {
  return {
    format: REPORT_FORMAT,
    verifier: "self",
    label: REPORT_LABEL,
    scope: SCOPE_NOTE,
    result: "passed",
    failure: null,
    context: { repository: null, commit: null, runUrl: null },
    startedAt: "2026-12-19T10:00:00.000Z",
    finishedAt: "2026-12-19T10:01:00.000Z",
    durationSeconds: 60,
    backup: { format: "custom", bytes: 1234, sha256: "a".repeat(64), dumpedFrom: "16.4" },
    excludedSchemas: [],
    target: { kind: "local", image: null, serverVersion: "16.4" },
    restore: { durationSeconds: 1.2 },
    tables: [{ schema: "public", name: "customers", rows: 3 }],
    objects: { schema: 1, column: 3, index: 1, constraint: 1, sequence: 1, view: 0, materialized_view: 0, function: 0, policy: 0, trigger: 0, rls_enabled: 0 },
    extensions: ["plpgsql"],
    placeholderRoles: [],
    warnings: [],
    notExercised: ["Your live database was not compared."],
    ...overrides,
  }
}

const RUN = { tool: "kryptlox-restore-check" as const, toolVersion: "0.1.0", toolDigest: null, ci: null }

function keyEnv(name: string) {
  const key = generateSigningKey()
  return { key, env: { [name]: key.privateKeyPem } as NodeJS.ProcessEnv }
}

// --- The label and the scope -------------------------------------------------------------------

test('every report is labelled "Self-signed, not independently verified." in core, verifier and schemas', () => {
  assert.equal(REPORT_LABEL, "Self-signed, not independently verified.")
  assert.equal(SELF_REPORT_LABEL, REPORT_LABEL)
  assert.equal(SELF_REPORT_FORMAT, REPORT_FORMAT)
  const schema = JSON.parse(readFileSync(path.join(root, "schema", "report.schema.json"), "utf8"))
  assert.equal(schema.properties.label.const, REPORT_LABEL)
  assert.equal(schema.properties.verifier.const, "self")
  const signed = JSON.parse(readFileSync(path.join(root, "schema", "signed-report.schema.json"), "utf8"))
  assert.equal(signed.properties.report.properties.label.const, REPORT_LABEL)
  assert.equal(signed.additionalProperties, false)
  assert.ok(!("countersignature" in signed.properties))
  assert.ok(SIGNED_REPORT_STATEMENT.doesNotClaim[0]!.startsWith("Self-signed, not independently verified"))
  const report = sampleReport()
  assert.ok(renderText(report).includes(REPORT_LABEL))
  assert.ok(renderSummary(report).includes(REPORT_LABEL))
})

test("every place a person reads says it tests backup files they provide, not a hosting company's built-in backups", () => {
  assert.equal(SCOPE_NOTE, "This tests backup files you provide, not a hosting company's built-in backups.")
  assert.ok(USAGE.includes(SCOPE_NOTE))
  assert.ok(renderText(sampleReport()).includes(SCOPE_NOTE))
  assert.ok(renderSummary(sampleReport()).includes(SCOPE_NOTE))
  assert.equal(sampleReport().scope, SCOPE_NOTE)
  assert.ok(readFileSync(path.join(root, "README.md"), "utf8").includes("not a hosting company's built-in backups"))
  assert.ok(KEYGEN_USAGE.includes("self-signed, not independently verified"))
})

test("the report schema lists exactly the report's fields", () => {
  const schema = JSON.parse(readFileSync(path.join(root, "schema", "report.schema.json"), "utf8"))
  assert.deepEqual(Object.keys(schema.properties).sort(), Object.keys(sampleReport()).sort())
  assert.deepEqual([...schema.required].sort(), Object.keys(sampleReport()).sort())
  assert.equal(schema.additionalProperties, false)
})

// --- No database connection, ever -----------------------------------------------------------------

test("connection strings and connection options are refused with a clear message, value never echoed", async () => {
  for (const text of ["postgres://user:hunter2@db.example.test/app", "postgresql://x", "host=db.example.test dbname=app password=hunter2", "mysql://x", " dbname=app"]) {
    assert.ok(looksLikeConnectionString(text), text)
  }
  for (const text of ["backup.dump", "/var/backups/app.dump", "./dir/app.d", "C:\\backups\\x.dump"]) assert.ok(!looksLikeConnectionString(text), text)
  assert.equal(connectionAttempt(["--database-url", "x"], {}), "--database-url")
  assert.equal(connectionAttempt(["--database-url-env=DATABASE_URL"], {}), "--database-url-env")
  assert.equal(connectionAttempt(["--dsn=postgres://x"], {}), "--dsn")
  assert.equal(connectionAttempt(["postgres://user:hunter2@h/db"], {}), "a connection string")
  assert.equal(connectionAttempt(["--dump-file=postgres://user:hunter2@h/db"], {}), "a connection string")
  assert.equal(connectionAttempt(["x.dump"], { RESTORE_CHECK_DATABASE_URL: "postgres://x" }), "RESTORE_CHECK_DATABASE_URL")
  assert.equal(connectionAttempt(["x.dump"], { DATABASE_URL: "postgres://user:hunter2@h/db" }), null, "DATABASE_URL in the environment is ignored, not used")
  for (const argv of [["postgres://user:hunter2@h/db"], ["--database-url", "postgres://user:hunter2@h/db"], ["--dump-file", "host=h password=hunter2"]]) {
    let out = ""
    let err = ""
    const code = await runCli([...argv, "--format", "json"], {}, { out: (t) => void (out += t), err: (t) => void (err += t) })
    assert.equal(code, 4)
    assert.ok(err.includes(CONNECTION_REFUSAL), err)
    assert.ok(!(out + err).includes("hunter2"), "the value is never echoed")
    assert.equal(JSON.parse(out).code, "usage")
  }
})

test("a DATABASE_URL or PGPASSWORD in the environment never reaches the output", async () => {
  let out = ""
  const code = await runCli(["--help"], { DATABASE_URL: "postgres://u:hunter2@h/db", PGPASSWORD: "hunter2" }, { out: (t) => void (out += t) })
  assert.equal(code, 0)
  assert.ok(!out.includes("hunter2"))
  assert.ok(!USAGE.includes("DATABASE_URL"))
})

test("options: the backup is the argument or --dump-file; deep and fail-on are gone", () => {
  const options = parseCli(["backup.dump"], {}, "/work")
  assert.ok(typeof options === "object")
  assert.equal(options.dumpFile, "/work/backup.dump")
  assert.equal((parseCli(["--dump-file", "x.d"], {}, "/w") as { dumpFile: string }).dumpFile, "/w/x.d")
  assert.equal((parseCli([], { RESTORE_CHECK_DUMP_FILE: "e.dump" }, "/w") as { dumpFile: string }).dumpFile, "/w/e.dump")
  assert.throws(() => parseCli([], {}), UsageError)
  assert.throws(() => parseCli(["a.dump", "b.dump"], {}), UsageError)
  assert.throws(() => parseCli(["a.dump", "--dump-file", "b.dump"], {}), UsageError)
  for (const flag of ["--deep", "--fail-on=restore_error", "--countersign"]) assert.throws(() => parseCli(["a.dump", flag], {}), UsageError, flag)
  assert.throws(() => parseCli(["a.dump", "--target", "local", "--postgres-image", "postgres:17"], {}), UsageError)
  assert.throws(() => parseCli(["a.dump", "--exclude-schemas", "a;drop"], {}), UsageError)
})

// --- Redaction -----------------------------------------------------------------------------------

test("redactError keeps the error and drops values: DETAIL lines, key=(value) and literals", () => {
  const stderr = [
    "pg_restore: error: could not execute query: ERROR:  duplicate key value violates unique constraint \"customers_email_key\"",
    "DETAIL:  Key (email)=(secret@example.test) already exists.",
  ].join("\n")
  const out = redactError(stderr)
  assert.ok(out.includes("duplicate key value"))
  assert.ok(!out.includes("secret@example.test"))
  assert.equal(redactError("ERROR: invalid input syntax for type integer: 'hunter2'").includes("hunter2"), false)
  assert.equal(redactError('ERROR: value "hunter2 secret" is bad').includes("hunter2"), false)
  assert.equal(redactError("ERROR: Key (a, b)=(1, hunter2) conflicts").includes("hunter2"), false)
})

// --- The throwaway server ---------------------------------------------------------------------------

test("the container has no network, no capabilities, a read-only root and a socket only", () => {
  const args = dockerServerArgs({ name: "n", scope: "s", image: "postgres:17", user: "1000:1000", data: { kind: "bind", dir: "/d" }, socketDir: "/s" })
  const joined = args.join(" ")
  assert.ok(joined.includes("--network none"))
  assert.ok(joined.includes("--cap-drop ALL"))
  assert.ok(joined.includes("--read-only"))
  assert.ok(joined.includes("--security-opt no-new-privileges"))
  assert.deepEqual(args.slice(-3), ["postgres", "-c", "listen_addresses="])
  assert.ok(!args.includes("-p") && !args.includes("--publish"))
  const helper = dockerHelperArgs({ name: "h", scope: "s", image: "postgres:17", socketDir: "/s", volume: "v", chown: ["postgres:postgres", "/rc/sock"] }).join(" ")
  assert.ok(helper.includes("--network none") && helper.includes("--cap-drop ALL --cap-add CHOWN --cap-add DAC_READ_SEARCH"))
  assert.equal(isRootlessDocker('["name=seccomp,profile=builtin","name=rootless"]'), true)
  assert.equal(isRootlessDocker('["name=seccomp"]'), false)
  assert.equal(isRootlessDocker("not json"), false)
  assert.equal(unreachableAncestor("/a/b/c", { uid: 5, gid: 5 }, (d) => ({ mode: d === "/a" ? 0o700 : 0o755, uid: 0, gid: 0 })), "/a")
  assert.equal(unreachableAncestor("/a/b/c", { uid: 5, gid: 5 }, () => ({ mode: 0o755, uid: 0, gid: 0 })), null)
})

test("errors: every failure has a fix and a docs link; interrupted is an environment exit", () => {
  for (const [code, entry] of Object.entries(ERRORS)) assert.ok(entry.cause && entry.fix, code)
  assert.equal(exitCodeFor("interrupted"), 3)
  assert.equal(exitCodeFor("restore_failed"), 1)
  assert.equal(exitCodeFor(null), 0)
  assert.equal(JSON.parse(errorJson("usage", "x")).docs, "ERRORS.md#usage")
  assert.ok(!("database_url_missing" in ERRORS) && !("source_unreachable" in ERRORS) && !("restore_differs" in ERRORS))
})

// --- Signing and verification ------------------------------------------------------------------

test("a signed report verifies offline under its own key and carries the label", async () => {
  const { key, env } = keyEnv("K")
  const signing = takeSigningKey(env, "K", "--signing-key-env")
  assert.equal(env.K, undefined, "the key variable is removed")
  assert.equal(signing.fingerprint, key.fingerprint)
  const plan = await planChain({ previousReport: null, signing, rotateFrom: null, previousTrustKey: null })
  const envelope = signReport(sampleReport(), RUN, plan.chain, signing, null)
  assert.deepEqual(Object.keys(envelope).sort(), ["chain", "digest", "format", "report", "run", "signature", "signer", "statement"])
  assert.equal(envelope.signer.kind, "self")
  assert.equal(verifySignedReport(envelope, [key.fingerprint]).ok, true)
  assert.match(verifySignedReport(envelope, []).problems.join(), /untrusted key/)
  const dir = mkdtempSync(path.join(os.tmpdir(), "rc-unit-"))
  try {
    writeFileSync(path.join(dir, "r.signed.json"), JSON.stringify(envelope))
    const outcome = await verifyReportFile(path.join(dir, "r.signed.json"), { trustKeys: [key.fingerprint] })
    assert.equal(outcome.code, 0)
    assert.ok(outcome.text.includes("Self-signed, not independently verified."))
    assert.equal(outcome.json.label, REPORT_LABEL)
    // The HTML page verifies, and an edited page does not.
    const html = renderSignedHtml(envelope)
    assert.ok(html.includes(REPORT_LABEL) && html.includes(SCOPE_NOTE))
    writeFileSync(path.join(dir, "r.html"), html)
    assert.equal((await verifyReportFile(path.join(dir, "r.html"), { trustKeys: [key.fingerprint] })).code, 0)
    writeFileSync(path.join(dir, "r.html"), html.replace("<h1>Restore check passed", "<h1>Restore check PASSED!"))
    assert.equal((await verifyReportFile(path.join(dir, "r.html"), { trustKeys: [key.fingerprint] })).code, 1)
    // An unsigned report is refused: there is nothing to verify.
    writeFileSync(path.join(dir, "plain.json"), JSON.stringify(sampleReport()))
    const plain = await verifyReportFile(path.join(dir, "plain.json"), { trustKeys: [key.fingerprint] })
    assert.equal(plain.code, 4)
    assert.match(plain.text, /not signed/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("the verifier refuses unknown top-level fields, a changed label and a third-party signature block", async () => {
  const { env, key } = keyEnv("K")
  const signing = takeSigningKey(env, "K", "x")
  const plan = await planChain({ previousReport: null, signing, rotateFrom: null, previousTrustKey: null })
  const envelope = signReport(sampleReport(), RUN, plan.chain, signing, null)
  const withExtra = { ...envelope, extra: null } as unknown
  assert.match(verifySignedReport(withExtra, [key.fingerprint]).problems.join(), /unknown field/)
  // A report from an older tool with a third-party signature block gets one clear reason, not tamper wording.
  const older = verifySignedReport({ ...envelope, countersignature: { skipped: "no_token" } }, [key.fingerprint])
  assert.equal(older.ok, false)
  assert.deepEqual(older.problems, ["This report has a Kryptlox countersignature, which this free tool doesn't check. Use an older verifier."])
  const relabelled = signReport(sampleReport({ label: "Verified" as typeof REPORT_LABEL }), RUN, plan.chain, signing, null)
  assert.match(verifySignedReport(relabelled, [key.fingerprint]).problems.join(), /report\.label/)
  const tampered = JSON.parse(JSON.stringify(envelope)) as SignedRestoreReport
  ;(tampered.report as { result: string }).result = "failed"
  assert.match(verifySignedReport(tampered, [key.fingerprint]).problems.join(), /digest does not match/)
})

test("a chain: continue, rotate with both keys, and the verifier finds a gap", async () => {
  const a = keyEnv("A")
  const signingA = takeSigningKey(a.env, "A", "x")
  const dir = mkdtempSync(path.join(os.tmpdir(), "rc-chain-"))
  try {
    const first = signReport(sampleReport({ finishedAt: "2026-12-01T00:00:00.000Z" }), RUN, (await planChain({ previousReport: null, signing: signingA, rotateFrom: null, previousTrustKey: null })).chain, signingA, null)
    writeFileSync(path.join(dir, "1.signed.json"), JSON.stringify(first))
    const second = signReport(sampleReport({ finishedAt: "2026-12-02T00:00:00.000Z" }), RUN, (await planChain({ previousReport: path.join(dir, "1.signed.json"), signing: signingA, rotateFrom: null, previousTrustKey: null })).chain, signingA, null)
    writeFileSync(path.join(dir, "2.signed.json"), JSON.stringify(second))
    const b = keyEnv("B")
    const signingB = takeSigningKey(b.env, "B", "x")
    const third = signReport(sampleReport({ finishedAt: "2026-12-03T00:00:00.000Z" }), RUN, (await planChain({ previousReport: path.join(dir, "2.signed.json"), signing: signingB, rotateFrom: signingA, previousTrustKey: null })).chain, signingB, signingA)
    writeFileSync(path.join(dir, "3.signed.json"), JSON.stringify(third))
    const entries = [first, second, third].map((value, i) => ({ file: `${i + 1}.signed.json`, value }))
    assert.equal(verifySignedChain(entries, [a.key.fingerprint]).ok, true)
    const gap = verifySignedChain([entries[0]!, entries[2]!], [a.key.fingerprint])
    assert.equal(gap.ok, false)
    assert.ok(gap.findings.some((f) => f.kind === "missing_previous"))
    const folder = await verifyReportFile(dir, { trustKeys: [a.key.fingerprint] })
    assert.equal(folder.code, 0, folder.text)
    assert.ok(folder.text.includes(REPORT_LABEL))
    await assert.rejects(planChain({ previousReport: path.join(dir, "3.signed.json"), signing: signingA, rotateFrom: null, previousTrustKey: null }), SigningRefusal)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("keygen never overwrites and never prints the private key with --out", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "rc-keygen-"))
  try {
    let out = ""
    assert.equal(await runCli(["keygen", "--out", path.join(dir, "k.pem")], {}, { out: (t) => void (out += t), err: () => undefined }), 0)
    assert.ok(!out.includes("PRIVATE KEY"))
    assert.match(out, /Fingerprint: sha256:[0-9a-f]{64}/)
    assert.equal(await runCli(["keygen", "--out", path.join(dir, "k.pem")], {}, { out: () => undefined, err: () => undefined }), 4)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("a signing key that is missing or wrong refuses the run before the check, with exit 5", async () => {
  let err = ""
  const code = await runCli(["missing.dump", "--signing-key-env", "NOPE"], {}, { out: () => undefined, err: (t) => void (err += t) })
  assert.equal(code, 5)
  assert.match(err, /did not run/)
  // Built at run time so a secret scanner does not mistake the fixture for a real key.
  const pem = (body: string) => ["-----BEGIN", " PRIVATE", " KEY-----\n", body, "\n-----END", " PRIVATE", " KEY-----"].join("")
  const bad = { BAD: pem("not a key") }
  err = ""
  assert.equal(await runCli(["missing.dump", "--signing-key-env", "BAD"], bad, { out: () => undefined, err: (t) => void (err += t) }), 5)
  assert.ok(!err.includes("not a key"), "the key text is never echoed")
})

test("placeholder roles: the role names in CREATE POLICY ... TO, never public or pg_ roles", () => {
  const sql = [
    "CREATE POLICY p1 ON public.t FOR SELECT TO anon, authenticated USING (true);",
    'CREATE POLICY p2 ON public.t TO "Service Role", service_role USING ((id > 0));',
    "CREATE POLICY p3 ON public.t USING (false);",
    "CREATE POLICY p4 ON public.t TO PUBLIC, CURRENT_USER, pg_read_all_data USING (true);",
    "CREATE POLICY p5 ON public.t\n    TO supabase_admin\n    WITH CHECK (true);",
    "CREATE TABLE public.not_a_policy (x int);",
  ].join("\n")
  assert.deepEqual(policyRoles(sql), ["Service Role", "anon", "authenticated", "service_role", "supabase_admin"])
})

test("extensions the superuser creates: trusted or common data types, never ones that reach outside the database", () => {
  for (const name of ["dblink", "postgres_fdw", "file_fdw", "adminpack", "plpython3u", "plperlu", "pg_read_server_files"]) assert.ok(!EXTENSION_ALLOW_LIST.includes(name), name)
  assert.ok(EXTENSION_ALLOW_LIST.includes("pgcrypto") && EXTENSION_ALLOW_LIST.includes("postgis"))
})
