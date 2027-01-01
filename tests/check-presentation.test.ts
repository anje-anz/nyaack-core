import { describe, expect, it } from "vitest"

import {
  classifyCheckOutcome,
  displayOutcome,
  getScanCoverage,
  verdictFromRiskLevel,
} from "../src/check-presentation"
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

describe("classifyCheckOutcome", () => {
  it("treats plan skips as skipped, not ok", () => {
    const check = makeCheck({
      id: "security_deep_flow_analysis",
      category: "Flow",
      details: { reason: "deep_flow_skipped_not_requested", signalType: "informational" },
    })
    expect(classifyCheckOutcome(check)).toBe("skipped")
  })

  it("treats technical failures as unavailable, not critical", () => {
    const check = makeCheck({
      id: "security_web_risk",
      category: "Security",
      status: "failed",
      severity: "critical",
      issueCount: 1,
      details: { reason: "web_risk_billing_disabled", signalType: "technical_failure" },
    })
    expect(classifyCheckOutcome(check)).toBe("unavailable")
  })

  it("keeps confirmed risk as critical", () => {
    const check = makeCheck({
      severity: "critical",
      issueCount: 1,
      details: { reason: "ssl_expired", signalType: "confirmed_risk" },
    })
    expect(classifyCheckOutcome(check)).toBe("critical")
  })
})

describe("displayOutcome", () => {
  it("caps hygiene critical to warning", () => {
    const check = makeCheck({
      id: "security_headers",
      category: "Security",
      severity: "critical",
      issueCount: 3,
      details: { reason: "hardening_gap_general" },
    })
    expect(classifyCheckOutcome(check)).toBe("critical")
    expect(displayOutcome(check)).toBe("warning")
  })

  it("caps hypothesis critical without confirmed_risk to warning", () => {
    const check = makeCheck({
      id: "security_embed_risk_profile",
      category: "Security",
      severity: "critical",
      issueCount: 2,
      details: { reason: "embed_risk_high" },
    })
    expect(displayOutcome(check)).toBe("warning")
  })

  it("keeps fact-layer critical", () => {
    const check = makeCheck({
      id: "ssl_validity",
      severity: "critical",
      issueCount: 1,
      details: { reason: "ssl_expired", signalType: "confirmed_risk" },
    })
    expect(displayOutcome(check)).toBe("critical")
  })
})

describe("getScanCoverage", () => {
  it("counts executed vs skipped and marks Deep reserved", () => {
    const checks = [
      makeCheck({ id: "ssl_validity" }),
      makeCheck({
        id: "security_runtime_behavior",
        category: "Flow",
        details: { reason: "runtime_behavior_skipped_not_deep" },
      }),
      makeCheck({
        id: "security_deep_flow_analysis",
        category: "Flow",
        details: { reason: "deep_flow_skipped_not_requested" },
      }),
      makeCheck({
        id: "security_web_risk",
        category: "Security",
        status: "failed",
        details: { signalType: "technical_failure" },
      }),
    ]

    expect(getScanCoverage(checks)).toMatchObject({
      total: 4,
      executed: 1,
      skipped: 2,
      unavailable: 1,
      deepSkipped: 2,
      deepIncluded: false,
    })
  })
})

describe("verdictFromRiskLevel", () => {
  it("maps riskLevel, not score thresholds", () => {
    expect(verdictFromRiskLevel("SAFE")).toBe("safe")
    expect(verdictFromRiskLevel("WARNING")).toBe("review")
    expect(verdictFromRiskLevel("CRITICAL")).toBe("risk")
    expect(verdictFromRiskLevel(null)).toBe("unknown")
  })
})
