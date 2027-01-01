import { describe, expect, it } from "vitest"

import { buildScanNarrative, decisionLayerGroups, evidenceLayerForCheck, joinFindingLabels } from "../src/scan-narrative"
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

describe("evidence layers", () => {
  it("keeps hygiene checks in hygiene even with confirmed_risk", () => {
    expect(
      evidenceLayerForCheck(
        makeCheck({
          id: "security_headers",
          details: { signalType: "confirmed_risk", reason: "headers_missing" },
        })
      )
    ).toBe("hygiene")
  })

  it("keeps runtime scripts as hypothesis, headers as hygiene", () => {
    expect(evidenceLayerForCheck(makeCheck({ id: "security_runtime_injected_script" }))).toBe("hypothesis")
    expect(evidenceLayerForCheck(makeCheck({ id: "security_headers" }))).toBe("hygiene")
    expect(evidenceLayerForCheck(makeCheck({ id: "security_web_risk" }))).toBe("fact")
  })
})

describe("buildScanNarrative", () => {
  it("splits facts, hypotheses, and hygiene and keeps the score out of the contract", () => {
    const narrative = buildScanNarrative({
      scanMode: "hybrid",
      checks: [
        makeCheck({
          id: "security_sensitive_file_exposure",
          category: "Security",
          severity: "critical",
          issueCount: 1,
          details: { reason: "env_exposed", signalType: "confirmed_risk" },
        }),
        makeCheck({
          id: "security_seo_spam_signals",
          category: "Security",
          severity: "warning",
          issueCount: 1,
          details: { reason: "seo_spam_or_hacked_indicator", signalType: "suspicious_signal" },
        }),
        makeCheck({
          id: "security_headers",
          category: "Security",
          severity: "warning",
          issueCount: 1,
          details: { reason: "headers_missing" },
        }),
        makeCheck({
          id: "security_deep_flow_analysis",
          category: "Flow",
          details: { reason: "deep_flow_skipped_not_requested", signalType: "informational" },
        }),
      ],
    })

    expect(narrative.facts.map((item) => item.id)).toEqual(["security_sensitive_file_exposure"])
    expect(narrative.hypotheses.map((item) => item.id)).toEqual(["security_seo_spam_signals"])
    expect(narrative.hygiene.map((item) => item.id)).toEqual(["security_headers"])
    expect(narrative.decisionChecks.map((check) => check.id)).toEqual([
      "security_sensitive_file_exposure",
      "security_seo_spam_signals",
      "security_headers",
    ])
    expect(narrative.coverage.deepIncluded).toBe(false)
    expect(narrative.limitations).toContain("deep")
    expect(narrative.limitations).toContain("nuclei")
    expect(narrative.limitations).toContain("port_scan")
    expect(narrative.limitations).toContain("auth")
  })

  it("records guest-tier skips and bot walls as limitations", () => {
    const narrative = buildScanNarrative({
      scanMode: "passive",
      checks: [
        makeCheck({
          id: "dns_ct_subdomains",
          category: "DNS",
          details: { reason: "ct_skipped_tier", signalType: "informational" },
        }),
        makeCheck({
          id: "security_runtime_behavior",
          category: "Flow",
          details: { reason: "runtime_blocked_by_bot_wall", botWall: "vercel" },
        }),
      ],
    })
    expect(narrative.botWall).toBe(true)
    expect(narrative.limitations).toEqual(
      expect.arrayContaining(["ct", "takeover", "js_secrets", "web_risk", "bot_wall", "deep", "sitemap"])
    )
  })

  it("caps decision checks at 12 risk items", () => {
    const checks = Array.from({ length: 15 }, (_, index) =>
      makeCheck({
        id: `security_headers_${index}`,
        severity: "warning",
        issueCount: 1,
        details: { reason: `headers_missing_${index}` },
      })
    )
    const narrative = buildScanNarrative({ scanMode: "hybrid", checks })
    expect(narrative.decisionChecks).toHaveLength(12)
    expect(narrative.hygiene).toHaveLength(15)
  })

  it("records hygiene header gaps as warning even if the engine stored critical", () => {
    const narrative = buildScanNarrative({
      scanMode: "hybrid",
      checks: [
        makeCheck({
          id: "security_headers",
          category: "Security",
          severity: "critical",
          issueCount: 4,
          details: { reason: "hardening_gap_general" },
        }),
      ],
    })
    expect(narrative.hygiene).toEqual([
      expect.objectContaining({ id: "security_headers", outcome: "warning", reason: "hardening_gap_general" }),
    ])
    expect(narrative.coverage).toMatchObject({ executed: 1, skipped: 0, total: 1 })
  })

  it("adds client_routes_not_executed for SPA coverage without Deep", () => {
    const shallow = buildScanNarrative({
      scanMode: "hybrid",
      spaOrApp: true,
      checks: [makeCheck({ id: "status_code" })],
    })
    expect(shallow.limitations).toContain("client_routes_not_executed")
    const deep = buildScanNarrative({
      scanMode: "deep",
      spaOrApp: true,
      deepIncluded: true,
      checks: [makeCheck({ id: "status_code" })],
    })
    expect(deep.limitations).not.toContain("client_routes_not_executed")
  })
})

describe("joinFindingLabels", () => {
  it("caps long lists", () => {
    expect(joinFindingLabels(["a", "b", "c", "d"], 3)).toBe("a, b, c +1")
  })
})

describe("decisionLayerGroups", () => {
  it("groups decision checks by layer and drops empty layers", () => {
    const groups = decisionLayerGroups([
      makeCheck({
        id: "security_sensitive_file_exposure",
        severity: "critical",
        issueCount: 1,
        details: { reason: "env_exposed", signalType: "confirmed_risk" },
      }),
      makeCheck({
        id: "security_seo_spam_signals",
        severity: "warning",
        issueCount: 1,
        details: { reason: "seo_spam_or_hacked_indicator", signalType: "suspicious_signal" },
      }),
      makeCheck({
        id: "security_headers",
        severity: "warning",
        issueCount: 1,
        details: { reason: "headers_missing" },
      }),
    ])
    expect(groups.map((group) => group.layer)).toEqual(["fact", "hypothesis", "hygiene"])
    expect(groups[0]?.checks).toHaveLength(1)
    expect(groups[1]?.checks).toHaveLength(1)
    expect(groups[2]?.checks).toHaveLength(1)
  })
})
