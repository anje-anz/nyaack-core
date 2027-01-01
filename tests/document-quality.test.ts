import { describe, expect, it } from "vitest"

import { compileAreaScore } from "../src/area-scores"
import {
  assessCors,
  assessCsp,
  assessHsts,
  assessMtaSts,
  assessSri,
  parseMtaStsMode,
  type QualityAssessment,
} from "../src/checks/document-quality"
import { extractRdapCreated, extractRdapTransferLock } from "../src/checks/whois"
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

function asCheck(
  id: string,
  assessment: Pick<QualityAssessment, "reason" | "severity" | "issueCount" | "signalType">
): ScanCheckResult {
  return {
    id,
    category: "Security",
    name: id,
    priority: "medium",
    status: "done",
    issueCount: assessment.issueCount,
    severity: assessment.severity,
    summary: assessment.reason,
    details: { reason: assessment.reason, signalType: assessment.signalType },
  }
}

describe("document quality", () => {
  it("treats max-age=0 as HSTS that is not useful", () => {
    expect(assessHsts("max-age=0").reason).toBe("hsts_ineffective")
    expect(assessHsts("max-age=31536000; includeSubDomains; preload").reason).toBe("hsts_max_age_ok")
    expect(assessHsts(null).reason).toBe("hsts_not_present")
  })

  it("flags unsafe-inline on script-src and ignores style-src alone", () => {
    expect(assessCsp("default-src 'self'; script-src 'unsafe-inline'").reason).toBe("csp_unsafe_inline")
    expect(assessCsp("default-src 'self'; script-src 'unsafe-eval'").reason).toBe("csp_unsafe_eval")
    expect(assessCsp("style-src 'self'").reason).toBe("csp_script_src_missing")
    expect(assessCsp("default-src 'self'; style-src 'unsafe-inline'").reason).toBe("csp_script_src_ok")
    expect(assessCsp(null).reason).toBe("csp_not_present")
  })

  it("flags a wildcard CORS origin", () => {
    expect(assessCors("*").reason).toBe("cors_wildcard")
    expect(assessCors("https://shop.example").reason).toBe("cors_origin_scoped")
  })

  it("flags a third-party script without integrity and ignores a relative path", () => {
    const html = `
      <script src="/app.js"></script>
      <script src="https://cdn.example/lib.js"></script>
      <script integrity="sha256-abc" src="https://cdn.example/ok.js"></script>
    `
    const assessment = assessSri(html, "shop.example")
    expect(assessment.reason).toBe("sri_missing_integrity")
    expect(assessment.summary).toBe("cdn.example")
    expect(assessSri(`<script src="/app.js"></script>`, "shop.example").reason).toBe("sri_no_third_party")
  })

  it("reads the MTA-STS mode and does not grade a missing declaration", () => {
    expect(parseMtaStsMode("version: STSv1\nmode: testing\nmax_age: 86400\n")).toBe("testing")
    expect(assessMtaSts({ declared: false, mode: null, unavailable: false }).reason).toBe("mta_sts_not_declared")
    expect(assessMtaSts({ declared: true, mode: "testing", unavailable: false }).reason).toBe("mta_sts_mode_weak")
    expect(assessMtaSts({ declared: true, mode: "enforce", unavailable: false }).reason).toBe("mta_sts_mode_enforce")
  })

  it("keeps these warnings out of the area minimum", () => {
    const compiled = compileAreaScore([
      hostOk(),
      asCheck("security_hsts_quality", assessHsts("max-age=0")),
      asCheck("security_csp_quality", assessCsp("script-src 'unsafe-inline'")),
      asCheck("security_cors_quality", assessCors("*")),
      asCheck("security_sri", assessSri(`<script src="https://cdn.example/a.js"></script>`, "shop.example")),
      asCheck("dns_mta_sts", assessMtaSts({ declared: true, mode: "none", unavailable: false })),
      asCheck("whois_rdap_lock", {
        reason: "rdap_transfer_unlocked",
        severity: "warning",
        issueCount: 1,
        signalType: "informational",
      }),
    ])
    expect(compiled.score).toBe(100)
    expect(compiled.risk).toBe("SAFE")
  })
})

describe("rdap extras", () => {
  it("reads creation and transfer lock from the same payload", () => {
    const data = {
      status: ["client transfer prohibited"],
      events: [{ eventAction: "registration", eventDate: "2014-01-02T00:00:00Z" }],
    }
    expect(extractRdapCreated(data)).toBe("2014-01-02T00:00:00Z")
    expect(extractRdapTransferLock(data)).toBe("locked")
    expect(extractRdapTransferLock({ status: ["active"] })).toBe("unlocked")
    expect(extractRdapTransferLock({})).toBe("unknown")
  })
})
