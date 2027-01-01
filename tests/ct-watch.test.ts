import { describe, expect, it } from "vitest"

import { compileAreaScore } from "../src/area-scores"
import { assessCtCertWatch } from "../src/checks/ct-watch"
import { parseCrtshCertIds } from "../src/crtsh"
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

describe("ct cert watch", () => {
  it("keeps a new certificate on this name out of the minimum", () => {
    const outcome = assessCtCertWatch({ current: ["aa", "bb"], previous: ["aa"] })
    expect(outcome.reason).toBe("ct_cert_new")
    expect(outcome.issueCount).toBe(0)
    expect(outcome.newCertIds).toEqual(["bb"])
    const compiled = compileAreaScore([
      hostOk(),
      {
        id: "dns_ct_watch",
        category: "DNS",
        name: "Certificato su questo nome",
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

  it("records a baseline before it can call a certificate new", () => {
    expect(assessCtCertWatch({ current: ["aa"], previous: [] }).reason).toBe("ct_cert_baseline")
    expect(assessCtCertWatch({ current: ["aa"], previous: ["aa"] }).reason).toBe("ct_cert_unchanged")
    expect(assessCtCertWatch({ current: [], previous: [] }).reason).toBe("ct_cert_none")
    expect(assessCtCertWatch({ current: null, previous: ["aa"] }).reason).toBe("ct_cert_unavailable")
  })

  it("reads serials listed on the watched name", () => {
    const ids = parseCrtshCertIds([
      { common_name: "example.com", name_value: "example.com", serial_number: "AB", entry_timestamp: "2026-01-02" },
      { common_name: "*.example.com", name_value: "*.example.com", serial_number: "CD", entry_timestamp: "2026-01-03" },
      { common_name: "www.example.com", name_value: "www.example.com\nexample.com", serial_number: "EF", entry_timestamp: "2026-01-01" },
    ], "example.com")
    expect(ids).toEqual(["ab", "ef"])
  })
})
