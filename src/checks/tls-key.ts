import type { IssueSeverity } from "../types"

export type TlsKeyFact = {
  present: boolean
  bits: number | null
  curve: string | null
  rsa: boolean
}

export type TlsKeyReason = "tls_key_ok" | "tls_key_weak" | "tls_key_unavailable"

export type TlsKeyOutcome = {
  reason: TlsKeyReason
  severity: IssueSeverity
  issueCount: number
  signalType: "suspicious_signal" | "informational"
  summary: string
}

const CURVE_LABELS: Record<string, string> = {
  prime256v1: "P-256",
  secp256r1: "P-256",
  "P-256": "P-256",
  secp384r1: "P-384",
  "P-384": "P-384",
  secp521r1: "P-521",
  "P-521": "P-521",
}

export function tlsKeyLabel(fact: Pick<TlsKeyFact, "bits" | "curve" | "rsa">): string | null {
  if (fact.curve) return CURVE_LABELS[fact.curve] ?? fact.curve
  if (fact.rsa && fact.bits) return `RSA ${fact.bits}`
  return null
}

export function assessTlsKey(fact: TlsKeyFact): TlsKeyOutcome {
  const label = tlsKeyLabel(fact)
  if (!fact.present || fact.bits === null || !label) {
    return {
      reason: "tls_key_unavailable",
      severity: "ok",
      issueCount: 0,
      signalType: "informational",
      summary: "Certificate key unavailable.",
    }
  }
  const weak = fact.curve ? fact.bits < 256 : fact.bits < 2048
  if (weak) {
    return {
      reason: "tls_key_weak",
      severity: "warning",
      issueCount: 1,
      signalType: "suspicious_signal",
      summary: label,
    }
  }
  return {
    reason: "tls_key_ok",
    severity: "ok",
    issueCount: 0,
    signalType: "informational",
    summary: label,
  }
}
