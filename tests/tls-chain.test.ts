import { describe, expect, it } from "vitest"

import { compileAreaScore } from "../src/area-scores"
import { assessTlsChain, chainShape, type PresentedCert, type TlsChainFact } from "../src/checks/tls-chain"
import type { ScanCheckResult } from "../src/types"

function cert(subjectCN: string, issuerCN: string, fingerprint: string, issuer: PresentedCert | null = null): PresentedCert {
  return { subjectCN, issuerCN, fingerprint, issuer }
}

function fact(partial: Partial<TlsChainFact> & Pick<TlsChainFact, "authorizationError" | "authorized" | "selfSigned" | "issuerSent">): TlsChainFact {
  return { present: true, ...partial }
}

function hostOk(): ScanCheckResult {
  return {
    id: "dns_a_record",
    category: "DNS",
    name: "A",
    priority: "high",
    status: "done",
    issueCount: 0,
    severity: "ok",
    summary: "ok",
    details: {},
  }
}

describe("tls chain", () => {
  it("votes only when the leaf issuer was not sent", () => {
    const incomplete = assessTlsChain(fact({
      authorized: false,
      authorizationError: "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
      selfSigned: false,
      issuerSent: false,
    }))
    expect(incomplete.reason).toBe("tls_chain_incomplete")
    expect(incomplete.issueCount).toBe(1)

    const voted = compileAreaScore([
      hostOk(),
      {
        id: "ssl_chain",
        category: "SSL",
        name: "Catena TLS",
        priority: "medium",
        status: "done",
        issueCount: incomplete.issueCount,
        severity: incomplete.severity,
        summary: incomplete.summary,
        details: { reason: incomplete.reason, signalType: incomplete.signalType },
      },
    ])
    expect(voted.score).toBe(98)

    const quiet = [
      assessTlsChain(fact({ authorized: true, authorizationError: null, selfSigned: false, issuerSent: true })),
      assessTlsChain(fact({ authorized: false, authorizationError: "DEPTH_ZERO_SELF_SIGNED_CERT", selfSigned: true, issuerSent: false })),
      assessTlsChain(fact({ authorized: false, authorizationError: "SELF_SIGNED_CERT_IN_CHAIN", selfSigned: false, issuerSent: true })),
      assessTlsChain(fact({ authorized: false, authorizationError: "CERT_HAS_EXPIRED", selfSigned: false, issuerSent: true })),
      assessTlsChain(fact({ authorized: false, authorizationError: "ERR_TLS_CERT_ALTNAME_INVALID", selfSigned: false, issuerSent: true })),
      assessTlsChain({ present: false, authorized: false, authorizationError: null, selfSigned: false, issuerSent: false }),
    ]
    expect(quiet.map((item) => item.reason)).toEqual([
      "tls_chain_complete",
      "tls_chain_self_signed",
      "tls_chain_untrusted",
      "tls_chain_complete",
      "tls_chain_complete",
      "tls_chain_unavailable",
    ])
    expect(quiet.every((item) => item.issueCount === 0)).toBe(true)

    const other = assessTlsChain(fact({
      authorized: false,
      authorizationError: "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
      selfSigned: false,
      issuerSent: true,
    }))
    expect(other.reason).toBe("tls_chain_unavailable")
    expect(other.summary).not.toContain("ancora")
  })

  it("reads a missing issuer, a sent root, and a self-signed leaf", () => {
    expect(chainShape(cert("*.badssl.com", "YR1", "leaf"))).toEqual({ selfSigned: false, issuerSent: false })
    expect(chainShape(cert(
      "*.badssl.com",
      "BadSSL Untrusted Root Certificate Authority",
      "leaf",
      cert("BadSSL Untrusted Root Certificate Authority", "BadSSL Untrusted Root Certificate Authority", "root")
    ))).toEqual({ selfSigned: false, issuerSent: true })
    expect(chainShape(cert("*.badssl.com", "*.badssl.com", "leaf"))).toEqual({ selfSigned: true, issuerSent: false })
  })
})
