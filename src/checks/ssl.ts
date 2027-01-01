import { connect, type ConnectionOptions } from "node:tls"

import type { ScanCheckResult, ScanRuntimeContext } from "../types"
import { createCheckList } from "./progress"
import { assessTlsChain, chainShape, presentedFromPeer, type TlsChainFact } from "./tls-chain"
import { assessTlsKey, type TlsKeyFact } from "./tls-key"
import { normalizeDomain } from "./utils"
import { embeddedReceipts, provenReceipts, readLogList, type CtProof } from "../sct"
import { scanSignal } from "../scan-scope"
import { guardedLookup } from "../security"

interface CertData {
  validFrom: string
  validTo: string
  issuer: string
  subjectAltName?: string
  chain: TlsChainFact
  key: TlsKeyFact
  fingerprint: string | null
  protocol: string | null
  cipher: string | null
  ocspStaple: boolean
  serial: string | null
  raw: Buffer | null
  issuerRaw: Buffer | null
}

export type CtProofOutcome = {
  reason: "ct_proof_verified" | "ct_proof_absent" | "ct_proof_unverified" | "ct_proof_unread"
  summary: string
  receipts: number
  proofs: CtProof[]
}

/** Which public logs recorded the certificate in use, checked against each log's own signature. */
export async function readCtProof(raw: Buffer | null, issuerRaw: Buffer | null, logs = readLogList): Promise<CtProofOutcome> {
  if (!raw) return { reason: "ct_proof_unread", summary: "CT proof not read", receipts: 0, proofs: [] }
  if (!issuerRaw) return { reason: "ct_proof_unverified", summary: "CT proof not verified", receipts: 0, proofs: [] }
  try {
    const receipts = embeddedReceipts(raw, issuerRaw)
    if (receipts.length === 0) return { reason: "ct_proof_absent", summary: "No CT proof in the certificate", receipts: 0, proofs: [] }
    const proofs = provenReceipts(receipts, await logs())
    return proofs.length > 0
      ? { reason: "ct_proof_verified", summary: `Certificate recorded in ${proofs.length} public logs`, receipts: receipts.length, proofs }
      : { reason: "ct_proof_unverified", summary: "CT proof not verified", receipts: receipts.length, proofs }
  } catch {
    return { reason: "ct_proof_unverified", summary: "CT proof not verified", receipts: 0, proofs: [] }
  }
}

function matchesSan(subjectAltName: string | undefined, domain: string): boolean {
  if (!subjectAltName) return false
  const normalized = domain.toLowerCase()
  const candidates = subjectAltName
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.toUpperCase().startsWith("DNS:"))
    .map((entry) => entry.slice(4).toLowerCase())
  return candidates.some((candidate) => {
    if (candidate === normalized) return true
    if (candidate.startsWith("*.")) {
      const suffix = candidate.slice(1)
      return normalized.endsWith(suffix)
    }
    return false
  })
}

const WEAK_PROTOCOLS = new Set(["SSLv3", "TLSv1", "TLSv1.1"])
const WEAK_CIPHER = /RC4|3DES|DES|NULL|EXPORT|MD5|anon/i

export function assessTlsSession(input: { protocol: string | null; cipher: string | null }): {
  reason: "tls_session_ok" | "tls_session_weak" | "tls_session_unread"
  severity: "ok" | "warning"
  issueCount: number
  summary: string
} {
  if (!input.protocol && !input.cipher) {
    return { reason: "tls_session_unread", severity: "ok", issueCount: 0, summary: "Protocol not read." }
  }
  const weak = (input.protocol ? WEAK_PROTOCOLS.has(input.protocol) : false) || (input.cipher ? WEAK_CIPHER.test(input.cipher) : false)
  if (weak) {
    return {
      reason: "tls_session_weak",
      severity: "warning",
      issueCount: 1,
      summary: [input.protocol, input.cipher].filter(Boolean).join(" "),
    }
  }
  return {
    reason: "tls_session_ok",
    severity: "ok",
    issueCount: 0,
    summary: [input.protocol, input.cipher].filter(Boolean).join(" "),
  }
}

function getCertificate(domain: string): Promise<CertData> {
  const signal = scanSignal()
  return new Promise((resolve, reject) => {
    signal?.throwIfAborted()
    let ocspStaple = false
    const socket = connect(
      {
        host: domain,
        port: 443,
        servername: domain,
        rejectUnauthorized: false,
        requestOCSP: true,
        lookup: guardedLookup,
      } as ConnectionOptions,
      () => {
        const cert = socket.getPeerCertificate(true)
        const authorizationError = socket.authorizationError
        const authorized = socket.authorized
        const protocol = socket.getProtocol()
        const cipher = socket.getCipher()
        socket.end()
        if (!cert || Object.keys(cert).length === 0) {
          reject(new Error("No certificate data"))
          return
        }
        const presented = presentedFromPeer(cert)
        const shape = chainShape(presented)
        resolve({
          validFrom: cert.valid_from,
          validTo: cert.valid_to,
          issuer: Array.isArray(cert.issuer?.O)
            ? cert.issuer.O[0]
            : Array.isArray(cert.issuer?.CN)
              ? cert.issuer.CN[0]
              : cert.issuer?.O || cert.issuer?.CN || "Unknown",
          subjectAltName: cert.subjectaltname,
          chain: {
            present: true,
            authorized,
            authorizationError: authorizationError
              ? authorizationError instanceof Error
                ? authorizationError.message
                : String(authorizationError)
              : null,
            selfSigned: shape.selfSigned,
            issuerSent: shape.issuerSent,
          },
          key: {
            present: true,
            bits: typeof cert.bits === "number" ? cert.bits : null,
            curve: cert.nistCurve || cert.asn1Curve || null,
            rsa: Boolean(cert.exponent) && !cert.asn1Curve && !cert.nistCurve,
          },
          fingerprint: typeof cert.fingerprint256 === "string" ? cert.fingerprint256 : null,
          protocol,
          cipher: cipher?.standardName || cipher?.name || null,
          ocspStaple,
          serial: typeof cert.serialNumber === "string" ? cert.serialNumber.toLowerCase() : null,
          raw: cert.raw ?? null,
          issuerRaw: cert.issuerCertificate && cert.issuerCertificate !== cert ? (cert.issuerCertificate.raw ?? null) : null,
        })
      }
    )
    socket.on("OCSPResponse", (response) => {
      ocspStaple = Boolean(response && response.length > 0)
    })
    const stop = () => socket.destroy(signal?.reason)
    signal?.addEventListener("abort", stop, { once: true })
    socket.on("close", () => signal?.removeEventListener("abort", stop))
    socket.on("error", reject)
    socket.setTimeout(7000, () => {
      socket.destroy(new Error("TLS timeout"))
    })
  })
}

export async function runSslChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const domain = normalizeDomain(ctx.domain)
  const results = createCheckList(ctx)
  let cert: CertData | null = null

  try {
    void base.ssl_validity
    cert = await getCertificate(domain)
    ctx.cache.set("ssl.cert", cert)
    ctx.cache.set("vantage.localFingerprint", cert.fingerprint)
  } catch {
    cert = null
  }
  // A wildcard certificate does not name this host in CT, so it cannot be compared with that list.
  const namesHost = cert?.subjectAltName?.toLowerCase().split(",").some((entry) => entry.trim() === `dns:${domain}`)
  const issued = cert ? Date.parse(cert.validFrom) : Number.NaN
  ctx.cache.set(
    "ssl.served",
    cert?.serial && namesHost ? { id: cert.serial, issuedAt: Number.isFinite(issued) ? new Date(issued).toISOString() : null } : null
  )

  {
    const item = { ...base.ssl_validity }
    item.status = "done"
    if (!cert) {
      item.issueCount = 1
      item.severity = "critical"
      item.summary = "No certificate presented"
      item.details = { reason: "ssl_missing", signalType: "confirmed_risk" }
    } else {
      const notBefore = new Date(cert.validFrom)
      const notAfter = new Date(cert.validTo)
      const now = Date.now()
      const notYet = Number.isFinite(notBefore.getTime()) && notBefore.getTime() > now
      const expired = Number.isFinite(notAfter.getTime()) && notAfter.getTime() < now
      const dated = !notYet && !expired
      item.issueCount = dated ? 0 : 1
      item.severity = dated ? "ok" : "critical"
      item.summary = dated
        ? "Certificate presented, dates current"
        : notYet
          ? "Certificate not valid yet"
          : "Certificate presented and expired"
      item.details = {
        reason: dated ? "ssl_dates_current" : notYet ? "ssl_not_yet_valid" : "ssl_dates_expired",
        signalType: dated ? "informational" : "confirmed_risk",
        validFrom: cert.validFrom,
        validTo: cert.validTo,
        authorized: cert.chain.authorized,
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.ssl_expiry }
    if (!cert) {
      item.status = "done"
      item.issueCount = 1
      item.severity = "critical"
      item.summary = "Expiry unavailable"
      item.details = { reason: "ssl_expiry_unavailable", signalType: "technical_failure" }
    } else {
      const expiresAt = new Date(cert.validTo)
      const remainingDays = Math.floor((expiresAt.getTime() - Date.now()) / 86400000)
      item.status = "done"
      item.issueCount = remainingDays < 14 ? 1 : 0
      item.severity = remainingDays < 14 ? "warning" : "ok"
      item.summary = `Expires in ${remainingDays} days`
      item.details = {
        validTo: cert.validTo,
        remainingDays,
        reason: remainingDays < 14 ? "ssl_expiry_soon" : "ssl_expiry_ok",
        signalType: remainingDays < 14 ? "suspicious_signal" : "informational",
      }
      ctx.cache.set("ssl.remainingDays", remainingDays)
    }
    results.push(item)
  }

  {
    const item = { ...base.ssl_issuer }
    item.status = "done"
    item.issueCount = cert ? 0 : 1
    item.severity = cert ? "ok" : "warning"
    item.summary = cert ? `Issuer: ${cert.issuer}` : "Issuer unavailable"
    item.details = cert
      ? { issuer: cert.issuer, reason: "ssl_issuer_ok", signalType: "informational" }
      : { reason: "ssl_issuer_unavailable", signalType: "technical_failure" }
    results.push(item)
  }

  {
    const item = { ...base.ssl_mismatch }
    item.status = "done"
    if (!cert) {
      item.issueCount = 1
      item.severity = "warning"
      item.summary = "The name cannot be matched without a certificate"
      item.details = { reason: "ssl_mismatch_check_skipped_no_cert" }
    } else {
      const sanMatch = matchesSan(cert.subjectAltName, domain)
      item.issueCount = sanMatch ? 0 : 1
      item.severity = sanMatch ? "ok" : "critical"
      item.summary = sanMatch ? "The certificate covers this name" : "The certificate may not cover this name"
      item.details = sanMatch
        ? { reason: "ssl_san_match" }
        : { reason: "ssl_san_mismatch", subjectAltName: cert.subjectAltName ?? "" }
    }
    results.push(item)
  }

  {
    const item = { ...base.ssl_chain }
    const outcome = assessTlsChain(
      cert?.chain ?? {
        present: false,
        authorized: false,
        authorizationError: null,
        selfSigned: false,
        issuerSent: false,
      }
    )
    item.status = "done"
    item.issueCount = outcome.issueCount
    item.severity = outcome.severity
    item.summary = outcome.summary
    item.details = {
      reason: outcome.reason,
      signalType: outcome.signalType,
      ...(cert?.chain.authorizationError ? { authorizationError: cert.chain.authorizationError } : {}),
    }
    results.push(item)
  }

  {
    const item = { ...base.ssl_key }
    const outcome = assessTlsKey(
      cert?.key ?? { present: false, bits: null, curve: null, rsa: false }
    )
    item.status = "done"
    item.issueCount = outcome.issueCount
    item.severity = outcome.severity
    item.summary = outcome.summary
    item.details = {
      reason: outcome.reason,
      signalType: outcome.signalType,
      ...(cert?.key.bits ? { bits: cert.key.bits } : {}),
      ...(cert?.key.curve ? { curve: cert.key.curve } : {}),
    }
    results.push(item)
  }

  {
    const item = { ...base.ssl_protocol }
    const session = assessTlsSession({ protocol: cert?.protocol ?? null, cipher: cert?.cipher ?? null })
    item.status = "done"
    item.issueCount = session.issueCount
    item.severity = session.severity
    item.summary = session.summary
    item.details = {
      reason: session.reason,
      signalType: session.issueCount > 0 ? "suspicious_signal" : "informational",
      protocol: cert?.protocol ?? null,
      cipher: cert?.cipher ?? null,
    }
    results.push(item)
  }

  {
    const item = { ...base.ssl_ocsp_staple }
    item.status = "done"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = cert?.ocspStaple ? "OCSP staple present" : cert ? "No OCSP staple" : "OCSP staple not read"
    item.details = {
      reason: !cert ? "ocsp_staple_unread" : cert.ocspStaple ? "ocsp_staple_present" : "ocsp_staple_absent",
      signalType: "informational",
    }
    results.push(item)
  }

  {
    const item = { ...base.ssl_ct_proof }
    const proof = await readCtProof(cert?.raw ?? null, cert?.issuerRaw ?? null)
    item.status = "done"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = proof.summary
    item.details = {
      reason: proof.reason,
      signalType: "informational",
      receipts: proof.receipts,
      proofs: proof.proofs,
    }
    results.push(item)
  }

  return results
}
