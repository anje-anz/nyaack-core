import { describe, expect, it } from "vitest"

import { compileAreaScore } from "../src/area-scores"
import { assessTlsKey, type TlsKeyFact } from "../src/checks/tls-key"
import type { ScanCheckResult } from "../src/types"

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

function score(fact: TlsKeyFact) {
  const outcome = assessTlsKey(fact)
  return compileAreaScore([
    hostOk(),
    {
      id: "ssl_key",
      category: "SSL",
      name: "Chiave del certificato",
      priority: "medium",
      status: "done",
      issueCount: outcome.issueCount,
      severity: outcome.severity,
      summary: outcome.summary,
      details: { reason: outcome.reason, signalType: outcome.signalType },
    },
  ]).score
}

describe("tls key", () => {
  it("votes an RSA key under 2048 and a curve under P-256", () => {
    const rsa = assessTlsKey({ present: true, bits: 1024, curve: null, rsa: true })
    expect(rsa.reason).toBe("tls_key_weak")
    expect(rsa.summary).toContain("RSA 1024")
    expect(score({ present: true, bits: 1024, curve: null, rsa: true })).toBe(98)

    const curve = assessTlsKey({ present: true, bits: 192, curve: "secp192r1", rsa: false })
    expect(curve.reason).toBe("tls_key_weak")
    expect(score({ present: true, bits: 192, curve: "secp192r1", rsa: false })).toBe(98)
  })

  it("leaves a long key and a missing handshake off the minimum", () => {
    expect(assessTlsKey({ present: true, bits: 2048, curve: null, rsa: true }).reason).toBe("tls_key_ok")
    expect(assessTlsKey({ present: true, bits: 256, curve: "prime256v1", rsa: false }).summary).toBe("P-256")
    expect(assessTlsKey({ present: true, bits: 384, curve: "P-384", rsa: false }).reason).toBe("tls_key_ok")
    expect(assessTlsKey({ present: false, bits: null, curve: null, rsa: false }).reason).toBe("tls_key_unavailable")
    expect(score({ present: true, bits: 2048, curve: null, rsa: true })).toBe(100)
    expect(score({ present: true, bits: 256, curve: "P-256", rsa: false })).toBe(100)
    expect(score({ present: false, bits: null, curve: null, rsa: false })).toBe(100)
  })
})
