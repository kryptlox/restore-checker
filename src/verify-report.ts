/**
 * `kryptlox-restore-check verify-report`: offline checks of a signed report, needing nothing but the
 * files: no network, no database, no account.
 *
 * A signed restore-check report (`*.signed.json`, or the HTML page that embeds it), or a folder of
 * them as one chain. The trusted key fingerprint comes from the key's owner, out of band, as
 * `--trust-key`; never from the report. The checks are verify-signed.ts, which imports only
 * node:crypto. Every report is self-signed, not independently verified, and the output says so.
 *
 * Exit codes: 0 verified; 1 does not verify (every problem, gap, fork, restart, unexplained rotation
 * and late run is printed, and listed in --format json); 4 the file or folder is not usable.
 */
import { readdir, readFile, stat } from "node:fs/promises"
import path from "node:path"
import { describeFinding, SELF_REPORT_FORMAT, SELF_REPORT_LABEL, SIGNED_REPORT_FORMAT, verifySignedChain, verifySignedReport, type ChainEntry, type SignedRestoreReport } from "./verify-signed.js"
import { HTML_RENDER_META, HTML_RENDER_VERSION, renderSignedHtml } from "./signing.js"

export const MAX_REPORT_BYTES = 64 * 1024 * 1024

export const MAX_CHAIN_FILES = 100_000

export const VERIFY_USAGE = `Usage: kryptlox-restore-check verify-report --trust-key sha256:<fp> [--expect-every 7d] [--after sha256:<digest>]
                                            [--format text|json] <report.signed.json|report.html|folder>

Checks a signed restore-check report, or a folder of them (*.signed.json, other files ignored):
each report's digest and signature, that it is signed by a trusted key, and, across a folder, that
the chain has no gap, fork, restart, unexplained key rotation or (with --expect-every) late run.
Every report is ${SELF_REPORT_LABEL.replace(/\.$/, "")}: whoever ran the check holds the key.

  --trust-key sha256:<fp>   A fingerprint the key's owner gave you out of band (repeatable). Never
                            take it from the report itself.
  --expect-every DURATION   Longest expected interval between runs, e.g. 7d, 24h (folder only).
  --after sha256:<digest>   Folder only: the digest of the newest report you accepted before (for
                            example last period's). The folder then needs only the reports after it.
  --format text|json        json lists every problem and finding.

Exit codes: 0 verified, 1 does not verify (everything found is listed), 4 the file is not usable.
`

const EMBEDDED = /<script\s+type="application\/json"\s+id="restore-check-signed-report">([\s\S]*?)<\/script>/

/** The report's JSON: the file itself, or the element an HTML page embeds it in. */
export function reportJsonFrom(text: string): string {
  const trimmed = text.trimStart()
  if (trimmed.startsWith("{")) return text
  const match = EMBEDDED.exec(text)
  if (!match) throw new Error("no embedded report")
  return match[1]!
}

/** `7d`, `36h`, `90m` as milliseconds, or null. */
export function parseDuration(text: string): number | null {
  const match = /^(\d{1,5})([dhm])$/.exec(text.trim())
  if (!match || Number(match[1]) === 0) return null
  return Number(match[1]) * { d: 86_400_000, h: 3_600_000, m: 60_000 }[match[2] as "d" | "h" | "m"]
}

export type VerifyOptions = { trustKeys?: string[]; expectEveryMs?: number; after?: string }

export type VerifyOutcome = { code: 0 | 1 | 4; text: string; json: Record<string, unknown> }

const LABEL_LINE = `  ${SELF_REPORT_LABEL} Whoever ran the check controls the machine and the key.`

export async function verifyReportFile(file: string, options: VerifyOptions = {}): Promise<VerifyOutcome> {
  const unusable = (why: string): VerifyOutcome => ({ code: 4, text: `kryptlox-restore-check: ${why}\n`, json: { ok: false, error: why, label: SELF_REPORT_LABEL } })
  const info = await stat(file).catch(() => null)
  if (info?.isDirectory()) return verifyChainFolder(file, options)
  if (options.after !== undefined) return unusable("--after applies to a folder of signed reports, not to one file.")
  if (!info?.isFile()) return unusable("the report file does not exist or is not a file.")
  if (info.size > MAX_REPORT_BYTES) return unusable("the report file is larger than 64 MiB.")
  let parsed: unknown
  let text: string
  try {
    text = await readFile(file, "utf8")
    parsed = JSON.parse(reportJsonFrom(text))
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("not an object")
  } catch {
    return unusable("the file is not a signed restore-check report (the .signed.json file, or the HTML page with its embedded JSON).")
  }
  const format = (parsed as { format?: unknown }).format
  if (format === SELF_REPORT_FORMAT) return unusable("this report is not signed, so there is nothing to verify. Run the check with --signing-key-env to get a .signed.json report.")
  if (format !== SIGNED_REPORT_FORMAT) return unusable(`the file is not a signed restore-check report (its format is not ${SIGNED_REPORT_FORMAT}).`)
  const isPage = !text.trimStart().startsWith("{")
  return verifySignedFile(parsed as SignedRestoreReport, options, isPage ? pageProblem(text, () => renderSignedHtml(parsed as SignedRestoreReport)) : null)
}

const describe = (value: unknown) => (typeof value === "string" ? value.replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 200) : "?")

/**
 * An HTML page is evidence only if what it shows is what its embedded report says: re-render it from
 * that report, with the renderer of the version the page names, and require the same bytes. A page
 * edited by hand (say, "failed" changed to "passed") then fails, even though its embedded report
 * still verifies.
 */
function pageProblem(text: string, render: () => string): string | null {
  const version = HTML_RENDER_META.exec(text)?.[1]
  if (version !== HTML_RENDER_VERSION) {
    return `the page was made by renderer version ${version === undefined ? "(none)" : JSON.stringify(version)}, which this verifier cannot re-render, so its visible text was not checked; verify the .signed.json instead`
  }
  let rendered: string
  try {
    rendered = render()
  } catch {
    return "the page's visible text does not match its signed report"
  }
  // CRLF and LF show the same page (an HTML parser turns CRLF into LF before anything is shown).
  const lf = (value: string) => value.replace(/\r\n/g, "\n")
  return lf(rendered) === lf(text) ? null : "the page's visible text does not match its signed report (the page was changed after it was made); verify the .signed.json instead"
}

function verifySignedFile(envelope: SignedRestoreReport, options: VerifyOptions, page: string | null = null): VerifyOutcome {
  const verified = verifySignedReport(envelope, options.trustKeys ?? [])
  const { check } = verified
  const problems = page ? [...verified.problems, page] : verified.problems
  const ok = problems.length === 0
  const report = envelope.report as { result?: unknown; finishedAt?: unknown }
  const lines: string[] = []
  const head = `sequence ${describe(String(envelope.chain?.sequence))}, ${describe(report.result)}, finished ${describe(report.finishedAt)}`
  if (ok) {
    lines.push(`Signed restore-check report VERIFIED: ${head}`)
    lines.push(`  Signed by:  ${check.signer}${check.cosigner ? ` (cosigned by ${check.cosigner}, rotated from it)` : ""}`)
    lines.push(`  Digest:     ${check.digest}`)
    lines.push(LABEL_LINE)
    lines.push("  One report alone cannot show a missing report: verify the whole folder for that.")
  } else {
    lines.push(`Signed restore-check report DOES NOT VERIFY: ${head}`)
    for (const problem of problems) lines.push(`  - ${describe(problem)}`)
  }
  return {
    code: ok ? 0 : 1,
    text: lines.join("\n") + "\n",
    json: { ok, label: SELF_REPORT_LABEL, problems, format: SIGNED_REPORT_FORMAT, digest: check.digest, signer: check.signer, cosigner: check.cosigner },
  }
}

async function verifyChainFolder(folder: string, options: VerifyOptions): Promise<VerifyOutcome> {
  const unusable = (why: string): VerifyOutcome => ({ code: 4, text: `kryptlox-restore-check: ${why}\n`, json: { ok: false, error: why, label: SELF_REPORT_LABEL } })
  const names = (await readdir(folder, { withFileTypes: true }).catch(() => null))?.filter((entry) => entry.isFile() && entry.name.endsWith(".signed.json")).map((entry) => entry.name).sort()
  if (!names) return unusable("the folder cannot be read.")
  if (names.length > MAX_CHAIN_FILES) return unusable(`the folder has more than ${MAX_CHAIN_FILES} signed reports.`)
  const entries: ChainEntry[] = []
  const problems: string[] = []
  for (const name of names) {
    const file = path.join(folder, name)
    const info = await stat(file)
    if (info.size > MAX_REPORT_BYTES) {
      problems.push(`${name}: larger than 64 MiB`)
      continue
    }
    try {
      entries.push({ file: name, value: JSON.parse(await readFile(file, "utf8")) })
    } catch {
      problems.push(`${name}: not JSON`)
    }
  }
  const result = verifySignedChain(entries, options.trustKeys ?? [], { expectEveryMs: options.expectEveryMs, after: options.after })
  const allProblems = [...problems, ...result.problems]
  const ok = result.ok && problems.length === 0
  const lines: string[] = []
  const last = result.order.length ? result.order.reduce((a, b) => (Date.parse(a.finishedAt) >= Date.parse(b.finishedAt) ? a : b)) : null
  lines.push(`Signed restore-check chain ${ok ? "VERIFIED" : "DOES NOT VERIFY"}: ${result.reports} report(s)${last ? `, newest sequence ${last.sequence} finished ${describe(last.finishedAt)}` : ""}`)
  if (options.after !== undefined) lines.push(`  Anchored: continues from ${options.after}, a report you accepted before; the reports before it were not checked here.`)
  if (ok) {
    const failed = result.order.filter((entry) => entry.result === "failed").length
    lines.push(`  Results:  ${result.order.length - failed} passed, ${failed} failed`)
    lines.push(`  Signers:  ${[...new Set(result.order.map((entry) => entry.signer))].join(", ")}`)
    lines.push("  No gap, fork, restart or unexplained rotation.")
    lines.push(LABEL_LINE)
    lines.push("  A report deleted after the newest one cannot show here: compare the newest date with what you expect.")
  }
  for (const problem of allProblems) lines.push(`  - problem: ${describe(problem)}`)
  for (const finding of result.findings) lines.push(`  - ${describe(describeFinding(finding))}`)
  return {
    code: ok ? 0 : 1,
    text: lines.join("\n") + "\n",
    json: { ok, label: SELF_REPORT_LABEL, format: SIGNED_REPORT_FORMAT, reports: result.reports, problems: allProblems, findings: result.findings, order: result.order },
  }
}
