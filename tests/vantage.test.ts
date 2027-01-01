import { describe, expect, it } from "vitest"

import { compileAreaScore } from "../src/area-scores"
import { assessHostVantage, parseDohAddresses } from "../src/checks/vantage"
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

describe("host vantage", () => {
  it("keeps an address disagreement out of the minimum", () => {
    const outcome = assessHostVantage({
      local: { ips: ["1.1.1.1"], fingerprint: "aa:bb" },
      remote: { ips: ["9.9.9.9"], fingerprint: null },
    })
    expect(outcome.reason).toBe("vantage_mismatch")
    expect(outcome.issueCount).toBe(0)
    expect(outcome.local?.ips).toEqual(["1.1.1.1"])
    expect(outcome.remote?.ips).toEqual(["9.9.9.9"])
    const compiled = compileAreaScore([
      hostOk(),
      {
        id: "host_vantage",
        category: "DNS",
        name: "Secondo punto di rete",
        priority: "medium",
        status: "done",
        issueCount: outcome.issueCount,
        severity: outcome.severity,
        summary: outcome.summary,
        details: { reason: outcome.reason, signalType: outcome.signalType },
      },
    ])
    expect(compiled.score).toBe(100)
  })

  it("treats the same addresses as one fact and does not invent a certificate disagreement", () => {
    const same = assessHostVantage({
      local: { ips: ["9.9.9.9", "1.1.1.1"], fingerprint: "AA:BB" },
      remote: { ips: ["1.1.1.1", "9.9.9.9"], fingerprint: null },
    })
    expect(same.reason).toBe("vantage_same")
    const certs = assessHostVantage({
      local: { ips: ["1.1.1.1"], fingerprint: "aa" },
      remote: { ips: ["1.1.1.1"], fingerprint: "bb" },
    })
    expect(certs.reason).toBe("vantage_mismatch")
    expect(certs.issueCount).toBe(0)
  })

  it("does not call a missing point a mismatch", () => {
    expect(assessHostVantage({ local: { ips: ["1.1.1.1"], fingerprint: null }, remote: null }).reason).toBe(
      "vantage_unavailable"
    )
    expect(parseDohAddresses({ Status: 2 })).toBeNull()
    expect(parseDohAddresses({ Status: 0, Answer: [{ type: 1, data: "1.2.3.4" }, { type: 5, data: "other.example" }] })).toEqual([
      "1.2.3.4",
    ])
  })
})
