/**
 * Signing for the restore check: `keygen`, loading your Ed25519 key from an environment variable,
 * checking the previous report before the check runs, and wrapping the finished report in a signed,
 * chained envelope. Every signed report is self-signed, not independently verified: you control the
 * machine and the key. Nothing is sent anywhere.
 *
 * The private key is read once from the environment variable you name, and that variable is deleted
 * from this process's environment before the check starts, so it is not inherited by any child
 * process (pg_restore, initdb, postgres, docker, getent, id). The value does stay in this process's
 * original /proc/<pid>/environ, readable by processes of the same user, for the life of the run; the
 * children run under other accounts or explicit minimal environments. The key is never an argument,
 * never written to disk by the check, never logged and never in a report. Every error here is fixed
 * text: none quotes the key.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, type KeyObject } from "node:crypto"
import { readdirSync, readFileSync } from "node:fs"
import { readFile, stat, writeFile } from "node:fs/promises"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { publicKeyFingerprint } from "./canonical.js"
import {
  checkSignedReport,
  SIGNED_REPORT_FORMAT,
  SIGNED_REPORT_STATEMENT,
  signedBytes,
  signedDigest,
  type SignedBody,
  type SignedChain,
  type SignedRestoreReport,
  type SignedRun,
  type SignedSigner,
} from "./verify-signed.js"
import type { RestoreCheckReport } from "./core.js"

/** Exit code 5: the signing key or the chain cannot be used. The check did not run. */
export const EXIT_SIGNING = 5
export const MAX_PREVIOUS_REPORT_BYTES = 64 * 1024 * 1024

export class SigningRefusal extends Error {}

export type SigningKey = { privateKey: KeyObject; publicKeyPem: string; fingerprint: string }

/** A fresh Ed25519 key: the private key as PKCS#8 PEM, the public key as SPKI PEM, and its fingerprint. */
export function generateSigningKey(): { privateKeyPem: string; publicKeyPem: string; fingerprint: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519")
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    fingerprint: publicKeyFingerprint(publicKey),
  }
}

/** Writes the private key to a new file, mode 0600. Never overwrites: an existing file is refused. */
export async function writePrivateKeyFile(file: string, privateKeyPem: string): Promise<void> {
  await writeFile(file, privateKeyPem, { mode: 0o600, flag: "wx" })
}

/**
 * Reads the private key from `env[name]` and deletes the variable from `env` and from `process.env`.
 * A key that is missing, does not parse or is not Ed25519 refuses the run: a misconfigured key
 * must never produce unsigned reports quietly. `what` names the key in the fixed error text.
 */
export function takeSigningKey(env: NodeJS.ProcessEnv, name: string, what: string): SigningKey {
  const raw = env[name]
  delete env[name]
  delete process.env[name]
  if (!raw || !raw.trim()) throw new SigningRefusal(`${what}: the environment variable ${name} is not set or is empty.`)
  let privateKey: KeyObject
  try {
    // A CI secret pasted as one line keeps literal "\n" sequences: accept those too.
    privateKey = createPrivateKey(raw.includes("-----BEGIN") ? raw.replace(/\\n/g, "\n") : raw)
  } catch {
    throw new SigningRefusal(`${what}: the value of ${name} is not a private key in PEM format.`)
  }
  if (privateKey.asymmetricKeyType !== "ed25519") throw new SigningRefusal(`${what}: the key in ${name} is not an Ed25519 key. Make one with kryptlox-restore-check keygen.`)
  const publicKey = createPublicKey(privateKey)
  return { privateKey, publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(), fingerprint: publicKeyFingerprint(publicKey) }
}

export type ChainPlan = {
  chain: SignedChain
  /** The previous report's signer, when there is one. */
  previousSigner: string | null
}

/**
 * Before the check: the previous report must be intact and signed by the key this run expects
 * it from, which is this run's own signing key, or on rotation the old key (`rotateFrom`, signed by
 * both) or the old key's fingerprint (`previousTrustKey`, old key gone). Anything else refuses the run.
 * With no previous report, this run starts a chain: sequence 1, `chainStart: true`.
 */
export async function planChain(options: { previousReport: string | null; signing: SigningKey; rotateFrom: SigningKey | null; previousTrustKey: string | null }): Promise<ChainPlan> {
  const { previousReport, signing, rotateFrom, previousTrustKey } = options
  if (!previousReport) {
    if (rotateFrom || previousTrustKey) throw new SigningRefusal("A key rotation needs --previous-report: the first report under the new key continues the old key's chain.")
    return { chain: { sequence: 1, previousDigest: null, chainStart: true, rotatedFrom: null }, previousSigner: null }
  }
  const info = await stat(previousReport).catch(() => null)
  if (!info?.isFile()) throw new SigningRefusal("--previous-report: the file does not exist or is not a file.")
  if (info.size > MAX_PREVIOUS_REPORT_BYTES) throw new SigningRefusal("--previous-report: the file is larger than 64 MiB.")
  let parsed: unknown
  try {
    parsed = JSON.parse(await readFile(previousReport, "utf8"))
  } catch {
    throw new SigningRefusal("--previous-report: the file is not JSON. Pass the previous run's .signed.json file.")
  }
  const check = checkSignedReport(parsed)
  if (!check.intact || !check.digest || !check.signer) {
    throw new SigningRefusal(`--previous-report: the previous report does not verify (${check.problems.join("; ")}).`)
  }
  const expected = rotateFrom?.fingerprint ?? previousTrustKey ?? signing.fingerprint
  const role = rotateFrom ? "the rotation key (--rotate-from-env)" : previousTrustKey ? "--previous-trust-key" : "this run's signing key"
  if (check.signer !== expected) {
    throw new SigningRefusal(`--previous-report: the previous report is signed by ${check.signer}, not by ${role} ${expected}. Its chain cannot be continued with this key.`)
  }
  const rotating = !!(rotateFrom || previousTrustKey)
  if (rotating && expected === signing.fingerprint) throw new SigningRefusal("A key rotation needs a new key: the signing key is the key it rotates from.")
  const previous = parsed as SignedRestoreReport
  return {
    chain: { sequence: previous.chain.sequence + 1, previousDigest: check.digest, chainStart: false, rotatedFrom: rotating ? expected : null },
    previousSigner: check.signer,
  }
}

const signerOf = (key: SigningKey): SignedSigner => ({ kind: "self", publicKeyPem: key.publicKeyPem, fingerprint: key.fingerprint })

/** The signed, chained envelope around the unchanged report. */
export function signReport(report: RestoreCheckReport, run: SignedRun, chain: SignedChain, signing: SigningKey, rotateFrom: SigningKey | null): SignedRestoreReport {
  const body: SignedBody = { format: SIGNED_REPORT_FORMAT, report: report as unknown as Record<string, unknown>, run, chain }
  const bytes = signedBytes(body)
  return {
    ...body,
    digest: signedDigest(body),
    signer: signerOf(signing),
    signature: sign(null, bytes, signing.privateKey).toString("base64"),
    ...(rotateFrom ? { cosigner: signerOf(rotateFrom), cosignature: sign(null, bytes, rotateFrom.privateKey).toString("base64") } : {}),
    statement: SIGNED_REPORT_STATEMENT,
  }
}

export const RUN_FIELDS_OMITTABLE = ["repository", "workflow", "runId", "commit"] as const
export type OmittableRunField = (typeof RUN_FIELDS_OMITTABLE)[number]

/**
 * A repository or run location fit to publish, or null. A remote URL can carry a credential (a
 * Jenkins GIT_URL with a user and token before the host, a Buildkite repository with an access token), so
 * the user and password are always removed, and a URL with a query string or fragment is dropped
 * whole: either can carry a token. Applies to every CI's repository and run URL, whatever the flags.
 * Fails closed: anything that still holds an "@" afterwards is dropped, whatever form it took.
 */
export function publicLocation(value: string | null | undefined): string | null {
  const out = locationWithoutUser(value)
  return out === null || out.includes("@") ? null : out
}

function locationWithoutUser(value: string | null | undefined): string | null {
  const text = value?.trim()
  if (!text || /[\s\u0000-\u001f\u007f]/.test(text)) return null
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    let url: URL
    try {
      url = new URL(text)
    } catch {
      return null
    }
    if (url.search || url.hash || text.includes("?") || text.includes("#")) return null
    url.username = ""
    url.password = ""
    return url.toString()
  }
  // No scheme: owner/name, or an scp-style remote (git@host:owner/name.git). Drop any user part.
  return text.replace(/^[^/]*@/, "") || null
}

/**
 * `run` from the CI's own standard variables only; you may drop the named fields. Leaving
 * out the repository also removes it from the workflow where the workflow names it: GitHub's
 * workflow ref starts with owner/name, and Buildkite's pipeline slug and Jenkins' job name usually
 * are the repository's name. Jenkins' BUILD_TAG holds the job name, so the build number replaces it
 * when the repository or the workflow is left out.
 */
export function signedRunInfo(env: NodeJS.ProcessEnv, toolVersion: string, toolDigest: string | null, omit: readonly OmittableRunField[] = []): SignedRun {
  let ci: string | null = null
  let fields: Pick<SignedRun, OmittableRunField> = { repository: null, workflow: null, runId: null, commit: null }
  if (env.GITHUB_ACTIONS === "true") {
    ci = "github-actions"
    fields = { repository: env.GITHUB_REPOSITORY || null, workflow: env.GITHUB_WORKFLOW_REF || env.GITHUB_WORKFLOW || null, runId: env.GITHUB_RUN_ID ? `${env.GITHUB_RUN_ID}.${env.GITHUB_RUN_ATTEMPT || "1"}` : null, commit: env.GITHUB_SHA || null }
  } else if (env.GITLAB_CI === "true") {
    ci = "gitlab-ci"
    fields = { repository: env.CI_PROJECT_PATH || null, workflow: env.CI_JOB_NAME || null, runId: env.CI_JOB_ID || null, commit: env.CI_COMMIT_SHA || null }
  } else if (env.BUILDKITE === "true") {
    ci = "buildkite"
    fields = { repository: env.BUILDKITE_REPO || null, workflow: env.BUILDKITE_PIPELINE_SLUG || null, runId: env.BUILDKITE_BUILD_ID || null, commit: env.BUILDKITE_COMMIT || null }
  } else if (env.CIRCLECI === "true") {
    ci = "circleci"
    fields = { repository: env.CIRCLE_PROJECT_REPONAME || null, workflow: env.CIRCLE_JOB || null, runId: env.CIRCLE_WORKFLOW_JOB_ID || env.CIRCLE_BUILD_NUM || null, commit: env.CIRCLE_SHA1 || null }
  } else if (env.JENKINS_URL) {
    ci = "jenkins"
    fields = { repository: env.GIT_URL || null, workflow: env.JOB_NAME || null, runId: env.BUILD_TAG || null, commit: env.GIT_COMMIT || null }
  }
  fields.repository = publicLocation(fields.repository)
  if (omit.includes("repository")) {
    if (ci === "github-actions" && fields.workflow) fields.workflow = fields.workflow.replace(/^[^/]+\/[^/]+\/(?=\.github\/)/, "")
    if (ci === "buildkite" || ci === "jenkins") fields.workflow = null
  }
  if (ci === "jenkins" && (omit.includes("repository") || omit.includes("workflow"))) fields.runId = env.BUILD_NUMBER || null
  for (const name of omit) delete fields[name]
  return { tool: "kryptlox-restore-check", toolVersion, toolDigest, ci, ...fields }
}

let cachedToolDigest: string | null | undefined
/**
 * SHA-256 over the compiled tool that is running: every .js file under the compiled `src` directory
 * this file belongs to (the build output, or the files in the image), as sorted `path sha256`
 * lines. Self-reported: it identifies the tool, it is not evidence about it. Null if unreadable.
 */
export function toolDigest(): string | null {
  if (cachedToolDigest !== undefined) return cachedToolDigest
  try {
    const srcRoot = path.dirname(fileURLToPath(import.meta.url))
    const files: string[] = []
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name)
        if (entry.isDirectory()) walk(full)
        else if (entry.isFile() && entry.name.endsWith(".js")) files.push(path.relative(srcRoot, full).split(path.sep).join("/"))
        if (files.length > 20_000) throw new Error("too many files")
      }
    }
    walk(srcRoot)
    files.sort()
    const lines = files.map((file) => `${file} ${createHash("sha256").update(readFileSync(path.join(srcRoot, file))).digest("hex")}`)
    cachedToolDigest = `sha256:${createHash("sha256").update(lines.join("\n"), "utf8").digest("hex")}`
  } catch {
    cachedToolDigest = null
  }
  return cachedToolDigest
}

/** `<report>.signed.json` beside the report: `x.json` → `x.signed.json`, anything else gets the suffix. */
export function signedReportPath(reportPath: string): string {
  return reportPath.endsWith(".json") ? `${reportPath.slice(0, -".json".length)}.signed.json` : `${reportPath}.signed.json`
}

/** The evidence branch's file name: `<sequence, 6 digits>-<finishedAt>.signed.json`, sortable. */
export function evidenceFileName(envelope: SignedRestoreReport): string {
  const finished = String((envelope.report as { finishedAt?: unknown }).finishedAt ?? "").replace(/[^0-9TZ]/g, "")
  return `${String(envelope.chain.sequence).padStart(6, "0")}-${finished}.signed.json`
}

const escapeHtml = (text: string) => text.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!)

/** The envelope as JSON that is safe inside a `<script>` element: no `<`, so no `</script>`. */
export function embeddableJson(value: unknown): string {
  return JSON.stringify(value).replace(/</g, "\\u003c").replace(/>/g, "\\u003e").replace(/&/g, "\\u0026").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029")
}

/**
 * The page renderer's version, in the page as `<meta name="restore-check-render">`. `verify-report`
 * re-renders a page from its embedded signed report with the renderer of that version and requires
 * the page to match byte for byte, so the visible text is checked too. Keep each released renderer.
 */
export const HTML_RENDER_VERSION = "1"
export const HTML_RENDER_META = /<meta name="restore-check-render" content="([^"]{1,20})">/

/**
 * A self-contained HTML page for people, with the signed envelope embedded so `verify-report`
 * accepts the page itself. No script runs: the embedded JSON is data, and the page's CSP allows
 * no script and no network. Deterministic: the same envelope always gives the same bytes.
 */
export function renderSignedHtml(envelope: SignedRestoreReport): string {
  const report = envelope.report as unknown as RestoreCheckReport
  const rows: Array<[string, string]> = [
    ["Result", report.result],
    ["Label", report.label],
    ["Finished", report.finishedAt],
    ["Tables restored", String(report.tables.length)],
    ["Rows restored", String(report.tables.reduce((sum, table) => sum + table.rows, 0))],
    ["Backup SHA-256", report.backup?.sha256 ?? "none"],
    ["Failure", report.failure ? `${report.failure.code}: ${report.failure.detail}` : "none"],
    ["Chain", `sequence ${envelope.chain.sequence}${envelope.chain.chainStart ? " (chain start)" : ""}${envelope.chain.rotatedFrom ? `, rotated from ${envelope.chain.rotatedFrom}` : ""}`],
    ["Signed by", envelope.signer.fingerprint],
    ...(envelope.cosigner ? ([["Cosigned by", envelope.cosigner.fingerprint]] as Array<[string, string]>) : []),
    ["Digest", envelope.digest],
    ["Tool", `${envelope.run.tool} ${envelope.run.toolVersion}`],
  ]
  const list = (items: readonly string[]) => items.map((item) => `<li>${escapeHtml(item)}</li>`).join("")
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="restore-check-render" content="${HTML_RENDER_VERSION}">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Restore check ${escapeHtml(report.result)}: ${escapeHtml(report.label)}</title>
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:52rem;margin:2rem auto;padding:0 1rem;color:#111}th{text-align:left;padding-right:1rem;vertical-align:top}td{word-break:break-all}code{font-size:13px}</style>
</head><body>
<h1>Restore check ${escapeHtml(report.result)}</h1>
<p><strong>${escapeHtml(report.label)}</strong>. Signed by the key of whoever ran the check.</p>
<p>${escapeHtml(report.scope)}</p>
<table>${rows.map(([k, v]) => `<tr><th>${escapeHtml(k)}</th><td><code>${escapeHtml(v)}</code></td></tr>`).join("")}</table>
<h2>What this report claims</h2><ul>${list(envelope.statement.claims)}</ul>
<h2>What it does not claim</h2><ul>${list(envelope.statement.doesNotClaim)}</ul>
<h2>Not exercised by this run</h2><ul>${list(report.notExercised)}</ul>
<p>Check it offline: <code>kryptlox-restore-check verify-report --trust-key ${escapeHtml(envelope.signer.fingerprint)} this-file.html</code>. Take the fingerprint from the key's owner, never from this page.</p>
<script type="application/json" id="restore-check-signed-report">${embeddableJson(envelope)}</script>
</body></html>
`
}
