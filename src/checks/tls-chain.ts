import type { IssueSeverity } from "../types"

export type PresentedCert = {
  subjectCN: string | null
  issuerCN: string | null
  fingerprint: string | null
  issuer: PresentedCert | null
}

export type TlsChainFact = {
  present: boolean
  authorized: boolean
  authorizationError: string | null
  selfSigned: boolean
  issuerSent: boolean
}

export type TlsChainReason =
  | "tls_chain_complete"
  | "tls_chain_incomplete"
  | "tls_chain_self_signed"
  | "tls_chain_untrusted"
  | "tls_chain_unavailable"

export type TlsChainOutcome = {
  reason: TlsChainReason
  severity: IssueSeverity
  issueCount: number
  signalType: "suspicious_signal" | "informational"
  summary: string
}

const INCOMPLETE_ERRORS = new Set([
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "UNABLE_TO_GET_ISSUER_CERT",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
])

const ANCHOR_WHEN_UNAUTHORIZED = new Set(["CERT_HAS_EXPIRED", "ERR_TLS_CERT_ALTNAME_INVALID"])

const OUTCOMES = {
  complete: {
    reason: "tls_chain_complete",
    severity: "ok",
    issueCount: 0,
    signalType: "informational",
    summary: "The TLS chain reaches a trust anchor.",
  },
  incomplete: {
    reason: "tls_chain_incomplete",
    severity: "warning",
    issueCount: 1,
    signalType: "suspicious_signal",
    summary: "The TLS chain is incomplete.",
  },
  selfSigned: {
    reason: "tls_chain_self_signed",
    severity: "ok",
    issueCount: 0,
    signalType: "informational",
    summary: "The certificate is self-signed.",
  },
  untrusted: {
    reason: "tls_chain_untrusted",
    severity: "ok",
    issueCount: 0,
    signalType: "informational",
    summary: "The chain reaches an unknown root.",
  },
  unavailable: {
    reason: "tls_chain_unavailable",
    severity: "ok",
    issueCount: 0,
    signalType: "informational",
    summary: "TLS chain unavailable.",
  },
} as const satisfies Record<string, TlsChainOutcome>

function cn(value: string | string[] | undefined): string | null {
  if (typeof value === "string" && value.trim()) return value.trim()
  if (Array.isArray(value)) {
    const first = value.find((entry) => typeof entry === "string" && entry.trim())
    return first ? first.trim() : null
  }
  return null
}

export function presentedFromPeer(cert: {
  subject?: { CN?: string | string[] }
  issuer?: { CN?: string | string[] }
  fingerprint256?: string
  issuerCertificate?: unknown
} | null): PresentedCert | null {
  if (!cert || Object.keys(cert).length === 0) return null
  const seen = new Set<unknown>()
  const walk = (current: typeof cert): PresentedCert | null => {
    if (!current || seen.has(current) || Object.keys(current).length === 0) return null
    seen.add(current)
    const next = current.issuerCertificate
    const issuer = next && typeof next === "object" ? walk(next as typeof cert) : null
    return {
      subjectCN: cn(current.subject?.CN),
      issuerCN: cn(current.issuer?.CN),
      fingerprint: current.fingerprint256 ?? null,
      issuer,
    }
  }
  return walk(cert)
}

export function chainShape(cert: PresentedCert | null): { selfSigned: boolean; issuerSent: boolean } {
  if (!cert) return { selfSigned: false, issuerSent: false }
  const selfSigned = Boolean(cert.subjectCN && cert.subjectCN === cert.issuerCN)
  const seen = new Set<string>()
  let current: PresentedCert | null = cert
  let issuerSent = false
  while (current) {
    const id = current.fingerprint ?? `${current.subjectCN}|${current.issuerCN}|${seen.size}`
    if (seen.has(id)) break
    seen.add(id)
    if (current !== cert) issuerSent = true
    current = current.issuer
  }
  return { selfSigned, issuerSent }
}

export function assessTlsChain(fact: TlsChainFact): TlsChainOutcome {
  if (!fact.present) return OUTCOMES.unavailable
  if (fact.authorized) return OUTCOMES.complete
  const error = fact.authorizationError ?? ""
  if (ANCHOR_WHEN_UNAUTHORIZED.has(error)) return OUTCOMES.complete
  if (fact.selfSigned && !fact.issuerSent) return OUTCOMES.selfSigned
  if (!fact.issuerSent && INCOMPLETE_ERRORS.has(error)) return OUTCOMES.incomplete
  if (error === "SELF_SIGNED_CERT_IN_CHAIN") return OUTCOMES.untrusted
  return OUTCOMES.unavailable
}
