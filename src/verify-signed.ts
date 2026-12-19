/**
 * Signed restore-check reports: the format, the signed bytes and the offline verifier for one report
 * or a whole chain.
 *
 * This file depends on nothing but `node:crypto` and canonical.ts, so anyone can read it in one
 * sitting and run it offline. The signing side is signing.ts, which uses the same `signedBytes` and
 * `signedDigest` from here.
 *
 * What a signature means here: tamper evidence, origin (this key) and, with the chain, completeness.
 * It is **not** independence. Every report is self-signed, not independently verified: whoever ran
 * the check controls the machine and the key. No third party signs anything.
 */
import { createHash, createPublicKey, verify, type KeyObject } from "node:crypto"
import { canonicalJson, publicKeyFingerprint } from "./canonical.js"

export const SIGNED_REPORT_FORMAT = "kryptlox.restore-check.signed.v1"
export const SIGNED_REPORT_CONTEXT = "kryptlox.restore-check.report-signature.v1\n"
/** Copies of core.ts `REPORT_FORMAT` and `REPORT_LABEL` (pinned by a test), so this file stands alone. */
export const SELF_REPORT_FORMAT = "kryptlox.restore-check.v1"
export const SELF_REPORT_LABEL = "Self-signed, not independently verified."

/** Fixed text: what a signed report claims and what it does not. The verifier requires it unchanged. */
export const SIGNED_REPORT_STATEMENT = Object.freeze({
  claims: Object.freeze([
    "This run, by this tool version, restored this backup file into a throwaway database on this date, and these checks gave these results.",
    "It was signed by the key with this fingerprint.",
  ]),
  doesNotClaim: Object.freeze([
    "Self-signed, not independently verified: whoever ran the check controls the machine and the signing key.",
    "It tests a backup file someone provided, not a hosting company's built-in backups, and it does not show that this file is the production backup or that it matches the database today.",
    "It does not test the whole recovery plan. It is not a certification.",
  ]),
})

export type SignedRun = {
  tool: "kryptlox-restore-check"
  toolVersion: string
  /** Self-reported: identifies the tool that ran, it is not evidence about it. */
  toolDigest: string | null
  ci: string | null
  repository?: string | null
  workflow?: string | null
  runId?: string | null
  commit?: string | null
}

export type SignedChain = { sequence: number; previousDigest: string | null; chainStart: boolean; rotatedFrom: string | null }

export type SignedSigner = { kind: "self"; publicKeyPem: string; fingerprint: string }

/** The four signed fields. */
export type SignedBody = { format: typeof SIGNED_REPORT_FORMAT; report: Record<string, unknown>; run: SignedRun; chain: SignedChain }

export type SignedRestoreReport = SignedBody & {
  digest: string
  signer: SignedSigner
  signature: string
  /** Rotation with both keys: the old key signs the same bytes. */
  cosigner?: SignedSigner | null
  cosignature?: string | null
  statement: { claims: readonly string[]; doesNotClaim: readonly string[] }
}

export const OLDER_COUNTERSIGNED = "This report has a Kryptlox countersignature, which this free tool doesn't check. Use an older verifier."

/** Every top-level field a signed report may have. Anything else is refused, so nothing rides along unsigned. */
const ENVELOPE_FIELDS = new Set(["format", "report", "run", "chain", "digest", "signer", "signature", "cosigner", "cosignature", "statement"])

export function signedBody(envelope: SignedBody): SignedBody {
  return { format: envelope.format, report: envelope.report, run: envelope.run, chain: envelope.chain }
}

/** The exact bytes the key signs. */
export function signedBytes(body: SignedBody): Buffer {
  return Buffer.from(SIGNED_REPORT_CONTEXT + canonicalJson(signedBody(body)), "utf8")
}

export function signedDigest(body: SignedBody): string {
  return `sha256:${createHash("sha256").update(canonicalJson(signedBody(body)), "utf8").digest("hex")}`
}

const FINGERPRINT = /^sha256:[0-9a-f]{64}$/
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/

export function isFingerprint(value: unknown): value is string {
  return typeof value === "string" && FINGERPRINT.test(value)
}

const isObject = (value: unknown): value is Record<string, unknown> => !!value && typeof value === "object" && !Array.isArray(value)
const show = (value: unknown) => (typeof value === "string" ? value.replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 120) : String(value))

/** The Ed25519 public key in a signer block, with its fingerprint recomputed from the PEM, or why not. */
function signerKey(signer: unknown, what: string): { key: KeyObject; fingerprint: string } | string {
  if (!isObject(signer) || signer.kind !== "self" || typeof signer.publicKeyPem !== "string") return `${what} is missing or malformed`
  let key: KeyObject
  try {
    key = createPublicKey(signer.publicKeyPem)
  } catch {
    return `${what}'s public key does not parse`
  }
  if (key.asymmetricKeyType !== "ed25519") return `${what}'s key is not an Ed25519 key`
  const fingerprint = publicKeyFingerprint(key)
  if (signer.fingerprint !== fingerprint) return `${what}'s fingerprint field does not match its public key`
  return { key, fingerprint }
}

function signatureVerifies(key: KeyObject, body: SignedBody, signature: unknown): boolean {
  try {
    if (typeof signature !== "string" || !BASE64.test(signature)) return false
    return verify(null, signedBytes(body), key, Buffer.from(signature, "base64"))
  } catch {
    return false
  }
}

export type SingleCheck = {
  /** Every check that does not depend on which keys are trusted passed. */
  intact: boolean
  problems: string[]
  digest: string | null
  signer: string | null
  /** Set when the report carries a valid cosignature by the old key (rotation with both keys). */
  cosigner: string | null
}

/**
 * Everything that can be checked from one report alone, recomputed from the file: shape, no unknown
 * fields, the format and the self-signed label, the fixed statement, the digest, the signer's
 * fingerprint from its PEM, the Ed25519 signature under this format's context, and a cosignature
 * when there is one. Which keys are trusted is the caller's decision, never the report's.
 */
export function checkSignedReport(value: unknown): SingleCheck {
  const problems: string[] = []
  const fail = (problem: string): SingleCheck => ({ intact: false, problems: [...problems, problem], digest: null, signer: null, cosigner: null })
  if (!isObject(value)) return fail("not a JSON object")
  // Reports from earlier releases could carry a countersignature by the company that wrote the tool.
  // This free tool does not check those: one clear reason, never "changed after it was signed".
  if (Object.hasOwn(value, "countersignature")) return fail(OLDER_COUNTERSIGNED)
  const unknown = Object.keys(value).filter((key) => !ENVELOPE_FIELDS.has(key))
  if (unknown.length > 0) problems.push(`unknown field(s) outside the signature: ${unknown.slice(0, 5).map(show).join(", ")}`)
  const envelope = value as Partial<SignedRestoreReport>
  if (envelope.format !== SIGNED_REPORT_FORMAT) return fail(`format is not ${SIGNED_REPORT_FORMAT}`)
  if (!isObject(envelope.report) || !isObject(envelope.run) || !isObject(envelope.chain)) return fail("report, run or chain is missing")
  const report = envelope.report
  if (report.format !== SELF_REPORT_FORMAT) problems.push(`report.format is not ${SELF_REPORT_FORMAT}`)
  if (report.label !== SELF_REPORT_LABEL) problems.push(`report.label is not "${SELF_REPORT_LABEL}"`)
  if (report.verifier !== "self") problems.push('report.verifier is not "self"')
  if (report.result !== "passed" && report.result !== "failed") problems.push("report.result is not passed or failed")
  if (typeof report.finishedAt !== "string" || Number.isNaN(Date.parse(report.finishedAt))) problems.push("report.finishedAt is not a time")
  if (envelope.run.tool !== "kryptlox-restore-check") problems.push('run.tool is not "kryptlox-restore-check"')
  const chain = envelope.chain
  if (!Number.isSafeInteger(chain.sequence) || chain.sequence < 1) problems.push("chain.sequence is not a whole number from 1")
  if (typeof chain.chainStart !== "boolean") problems.push("chain.chainStart is not true or false")
  if (chain.chainStart === true && (chain.sequence !== 1 || chain.previousDigest !== null)) problems.push("a chain start must be sequence 1 with no previous digest")
  if (chain.chainStart === false && !isFingerprint(chain.previousDigest)) problems.push("chain.previousDigest is not a sha256 digest")
  if (chain.rotatedFrom !== null && !isFingerprint(chain.rotatedFrom)) problems.push("chain.rotatedFrom is not a key fingerprint")
  if (chain.rotatedFrom !== null && chain.chainStart) problems.push("a chain start cannot be a rotation")
  if (canonicalJson(envelope.statement) !== canonicalJson(SIGNED_REPORT_STATEMENT)) problems.push("the statement of what the report claims is not the fixed text")
  const digest = signedDigest(envelope as SignedBody)
  if (envelope.digest !== digest) problems.push("the digest does not match the signed fields: the report was changed after it was signed")
  const signer = signerKey(envelope.signer, "the signer")
  if (typeof signer === "string") return fail(signer)
  if (!signatureVerifies(signer.key, envelope as SignedBody, envelope.signature)) problems.push("the signature does not verify under the signer's key")
  let cosigner: string | null = null
  const hasCosigner = envelope.cosigner !== undefined && envelope.cosigner !== null
  const hasCosignature = envelope.cosignature !== undefined && envelope.cosignature !== null
  if (hasCosigner !== hasCosignature) problems.push("cosigner and cosignature must come together")
  else if (hasCosigner) {
    const co = signerKey(envelope.cosigner, "the cosigner")
    if (typeof co === "string") problems.push(co)
    else if (!signatureVerifies(co.key, envelope as SignedBody, envelope.cosignature)) problems.push("the cosignature does not verify under the cosigner's key")
    else if (chain.rotatedFrom !== co.fingerprint) problems.push("the cosigner is not the key the report says it rotated from")
    else if (co.fingerprint === signer.fingerprint) problems.push("the cosigner is the signer itself")
    else cosigner = co.fingerprint
  }
  return { intact: problems.length === 0, problems, digest, signer: signer.fingerprint, cosigner }
}

/** One report, alone: intact, and signed by a trusted key (or cosigned on rotation from one). */
export function verifySignedReport(value: unknown, trustKeys: readonly string[]): { ok: boolean; problems: string[]; check: SingleCheck } {
  const check = checkSignedReport(value)
  const problems = [...check.problems]
  if (check.signer && !trustKeys.includes(check.signer)) {
    if (check.cosigner && trustKeys.includes(check.cosigner)) {
      // A rotation signed by both keys: the trusted old key vouches for the new one.
    } else problems.push(`signed by an untrusted key ${check.signer}${trustKeys.length ? "" : " (no --trust-key was given)"}`)
  }
  return { ok: problems.length === 0, problems, check }
}

/** Something to ask about. The chain verifies only when there is none. */
export type ChainFinding =
  | { kind: "missing_previous"; sequence: number; file: string; previousDigest: string }
  | { kind: "sequence_gap"; file: string; sequence: number; afterSequence: number }
  | { kind: "fork"; sequence: number; files: string[] }
  | { kind: "restart"; file: string; finishedAt: string }
  | { kind: "rotation_unconfirmed"; file: string; sequence: number; from: string; to: string }
  | { kind: "late"; file: string; sequence: number; finishedAt: string; previousFinishedAt: string; hours: number }
  | { kind: "anchor_not_followed"; after: string }

export type ChainEntry = { file: string; value: unknown }

export type ChainResult = {
  ok: boolean
  /** Reports that are not intact or not trusted, by file. */
  problems: string[]
  findings: ChainFinding[]
  reports: number
  /** In chain order. */
  order: Array<{ file: string; sequence: number; digest: string; signer: string; result: string; finishedAt: string }>
}

const finishedAtOf = (value: unknown) => String(((value as SignedRestoreReport).report as { finishedAt?: unknown }).finishedAt)

/**
 * A folder of signed reports. Reports are linked by `previousDigest`, not by file name: two
 * reports that follow the same report are a fork; a report whose previous report is not in the folder
 * is a gap; every chain start after the earliest is a restart. A change of signer is continuous only
 * when the new report is cosigned by the old key; `rotatedFrom` alone is a rotation to explain.
 * `expectEveryMs` reports any longer interval between consecutive runs, by `report.finishedAt`.
 *
 * `after` anchors the folder at a report accepted earlier (its digest), so one period's folder
 * verifies on its own: a report that follows the anchor is not a gap, and the anchor itself, if
 * present, is not asked for its predecessor. Two reports after the anchor are a fork; a folder in
 * which no report follows the anchor is `anchor_not_followed`; every chain start is a restart (the
 * chain began before the anchor). Trust is unchanged: the anchor is a digest, not a key.
 */
export function verifySignedChain(entries: readonly ChainEntry[], trustKeys: readonly string[], options: { expectEveryMs?: number; after?: string } = {}): ChainResult {
  const problems: string[] = []
  const findings: ChainFinding[] = []
  type Node = { file: string; value: SignedRestoreReport; digest: string; signer: string; cosigner: string | null }
  const byDigest = new Map<string, Node>()
  for (const entry of entries) {
    const check = checkSignedReport(entry.value)
    if (!check.intact || !check.digest || !check.signer) {
      for (const problem of check.problems) problems.push(`${entry.file}: ${problem}`)
      continue
    }
    // The same report under two names is one report.
    if (!byDigest.has(check.digest)) byDigest.set(check.digest, { file: entry.file, value: entry.value as SignedRestoreReport, digest: check.digest, signer: check.signer, cosigner: check.cosigner })
  }
  const nodes = [...byDigest.values()]
  const children = new Map<string, Node[]>()
  const roots: Node[] = []
  const afterAnchor: Node[] = []
  for (const node of nodes) {
    const chain = node.value.chain
    if (chain.chainStart) {
      roots.push(node)
      continue
    }
    const parent = byDigest.get(chain.previousDigest!)
    if (!parent) {
      if (options.after !== undefined && (node.digest === options.after || chain.previousDigest === options.after)) {
        if (chain.previousDigest === options.after) afterAnchor.push(node)
        roots.push(node)
        continue
      }
      findings.push({ kind: "missing_previous", sequence: chain.sequence, file: node.file, previousDigest: chain.previousDigest! })
      roots.push(node)
      continue
    }
    const list = children.get(parent.digest) ?? []
    list.push(node)
    children.set(parent.digest, list)
  }
  const byTime = (a: Node, b: Node) => Date.parse(finishedAtOf(a.value)) - Date.parse(finishedAtOf(b.value)) || (a.file < b.file ? -1 : 1)
  roots.sort(byTime)
  const firstStart = options.after === undefined ? roots.find((root) => root.value.chain.chainStart) : undefined
  for (const root of roots) {
    if (root.value.chain.chainStart && root !== firstStart && root.digest !== options.after) findings.push({ kind: "restart", file: root.file, finishedAt: finishedAtOf(root.value) })
  }
  if (options.after !== undefined) {
    const followed = nodes.some((node) => node.value.chain.previousDigest === options.after)
    if (!followed && nodes.length > 0) findings.push({ kind: "anchor_not_followed", after: options.after })
    if (afterAnchor.length > 1) {
      afterAnchor.sort(byTime)
      findings.push({ kind: "fork", sequence: afterAnchor[0]!.value.chain.sequence, files: afterAnchor.map((n) => n.file) })
    }
  }

  // Walk each segment from its root; trust flows from a trusted signer through cosigned rotations only.
  const order: ChainResult["order"] = []
  // Iterative, depth first: a chain of years of daily runs must not exhaust the call stack.
  const stack: Array<{ node: Node; parent: Node | null; parentTrusted: boolean }> = roots.map((node) => ({ node, parent: null, parentTrusted: false })).reverse()
  while (stack.length) {
    const { node, parent, parentTrusted } = stack.pop()!
    let trusted = trustKeys.includes(node.signer) || (!!parent && node.signer === parent.signer && parentTrusted)
    if (parent && node.signer !== parent.signer) {
      const rotatedFrom = node.value.chain.rotatedFrom
      if (rotatedFrom !== parent.signer) problems.push(`${node.file}: the signer changed from ${parent.signer} without a rotation from it`)
      else if (node.cosigner === parent.signer) trusted ||= parentTrusted
      else findings.push({ kind: "rotation_unconfirmed", file: node.file, sequence: node.value.chain.sequence, from: parent.signer, to: node.signer })
    } else if (parent && node.value.chain.rotatedFrom !== null) problems.push(`${node.file}: a rotation to the key that already signed the previous report`)
    else if (!parent && node.cosigner && trustKeys.includes(node.cosigner)) trusted = true
    if (!trusted) problems.push(`${node.file}: signed by an untrusted key ${node.signer}`)
    if (parent && node.value.chain.sequence !== parent.value.chain.sequence + 1) {
      findings.push({ kind: "sequence_gap", file: node.file, sequence: node.value.chain.sequence, afterSequence: parent.value.chain.sequence })
    }
    order.push({ file: node.file, sequence: node.value.chain.sequence, digest: node.digest, signer: node.signer, result: String(node.value.report.result), finishedAt: finishedAtOf(node.value) })
    const next = (children.get(node.digest) ?? []).sort(byTime)
    if (next.length > 1) findings.push({ kind: "fork", sequence: next[0]!.value.chain.sequence, files: next.map((n) => n.file) })
    for (let i = next.length - 1; i >= 0; i--) stack.push({ node: next[i]!, parent: node, parentTrusted: trusted })
  }

  if (options.expectEveryMs) {
    const timed = [...nodes].sort(byTime)
    for (let i = 1; i < timed.length; i++) {
      const gap = Date.parse(finishedAtOf(timed[i]!.value)) - Date.parse(finishedAtOf(timed[i - 1]!.value))
      if (gap > options.expectEveryMs) {
        findings.push({
          kind: "late",
          file: timed[i]!.file,
          sequence: timed[i]!.value.chain.sequence,
          finishedAt: finishedAtOf(timed[i]!.value),
          previousFinishedAt: finishedAtOf(timed[i - 1]!.value),
          hours: Math.round(gap / 36_000) / 100,
        })
      }
    }
  }
  if (entries.length === 0) problems.push("no signed reports (*.signed.json) were found")
  return { ok: problems.length === 0 && findings.length === 0, problems, findings, reports: nodes.length, order }
}

/** One line per finding. */
export function describeFinding(finding: ChainFinding): string {
  switch (finding.kind) {
    case "missing_previous":
      return `gap: ${show(finding.file)} (sequence ${finding.sequence}) follows a report that is not in the folder (${finding.previousDigest})`
    case "sequence_gap":
      return `gap: ${show(finding.file)} is sequence ${finding.sequence} but follows sequence ${finding.afterSequence}`
    case "fork":
      return `fork: ${finding.files.map(show).join(", ")} all follow the same report (sequence ${finding.sequence})`
    case "restart":
      return `restart: ${show(finding.file)} starts a new chain (${show(finding.finishedAt)}); ask why the previous report was not used`
    case "rotation_unconfirmed":
      return `rotation to explain: ${show(finding.file)} (sequence ${finding.sequence}) changed the key from ${finding.from} to ${finding.to} without a signature by the old key; trust the new key only after its owner confirms the rotation`
    case "anchor_not_followed":
      return `gap: no report in the folder follows the accepted report ${show(finding.after)}; ask for the report that came next`
    case "late":
      return `late: ${show(finding.file)} ran ${finding.hours} hours after the previous run (${show(finding.previousFinishedAt)} to ${show(finding.finishedAt)})`
  }
}
