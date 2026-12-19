/**
 * Canonical JSON and key fingerprints, shared by the signer (signing.ts) and the offline verifier
 * (verify-signed.ts). Depends on nothing but node:crypto.
 */
import { createHash, createPublicKey, type KeyObject } from "node:crypto"

/** JSON with object keys sorted at every level and undefined members left out: the signed bytes. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`
}

/** A public key's fingerprint: `sha256:<hex of the SPKI DER>`. */
export function publicKeyFingerprint(key: KeyObject | string): string {
  const object = typeof key === "string" ? createPublicKey(key) : key
  return `sha256:${createHash("sha256").update(object.export({ type: "spki", format: "der" })).digest("hex")}`
}
