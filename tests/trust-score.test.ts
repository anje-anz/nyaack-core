import { describe, expect, it } from "vitest"

import { calculateTrustScore } from "../src/trust-score"
import type { ScanCheckResult } from "../src/types"

function makeCheck(overrides: Partial<ScanCheckResult>): ScanCheckResult {
  return {
    id: "ssl_validity",
    category: "SSL",
    name: "SSL",
    priority: "high",
    status: "done",
    issueCount: 0,
    severity: "ok",
    summary: "ok",
    details: {},
    ...overrides,
  }
}

describe("calculateTrustScore", () => {
  it("ignores queued checks so an unfinished scan is not scored as 0", () => {
    const pending = makeCheck({
      id: "content_hash",
      category: "Content",
      status: "pending",
      severity: "ok",
    })
    const warning = makeCheck({
      id: "security_headers",
      category: "Security",
      severity: "warning",
      issueCount: 1,
      details: { signalType: "suspicious_signal" },
    })
    expect(calculateTrustScore([pending, warning])).toEqual({ score: 98, risk: "SAFE" })
    expect(calculateTrustScore([pending])).toEqual({ score: 100, risk: "SAFE" })
  })

  it("does not treat an offsite redirect hop as a trust or risk hit", () => {
    expect(
      calculateTrustScore([
        makeCheck({
          id: "redirect_external",
          category: "Redirect",
          issueCount: 0,
          severity: "ok",
          details: { reason: "redirect_external_offsite", signalType: "informational" },
        }),
      ])
    ).toEqual({ score: 100, risk: "SAFE" })
  })
})
