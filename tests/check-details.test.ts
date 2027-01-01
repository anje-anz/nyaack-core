import { describe, expect, it } from "vitest"

import { checkDetailLines, publicCheckDetails } from "../src/check-details"
import { scanResultToExportPayload, scanResultToJson, scanResultToMarkdown } from "../src/report-markdown"
import type { ScanCheckResult } from "../src/types"

function check(overrides: Partial<ScanCheckResult> = {}): ScanCheckResult {
  return {
    id: "dns_a_record",
    category: "DNS",
    name: "A",
    priority: "high",
    status: "done",
    issueCount: 0,
    severity: "ok",
    summary: "Indirizzi: 1.1.1.1",
    details: {
      reason: "dns_address_present",
      signalType: "informational",
      ipRecords: ["1.1.1.1", "1.0.0.1"],
      aRecords: ["1.1.1.1", "1.0.0.1"],
    },
    ...overrides,
  }
}

describe("check detail lines", () => {
  it("shows reason, signal, id, and recorded facts", () => {
    const lines = checkDetailLines(check())
    expect(lines).toContain("dns_address_present")
    expect(lines).toContain("signal informational")
    expect(lines).toContain("dns_a_record")
    expect(lines.some((line) => line.includes("1.1.1.1") && line.includes("1.0.0.1"))).toBe(true)
  })

  it("shows nested facts such as DNS history and vantage points", () => {
    const history = checkDetailLines(
      check({
        id: "dns_history_compare",
        details: {
          signalType: "informational",
          confidence: "low",
          current: { ip: ["1.1.1.1"], ns: ["ns.example"] },
          previous: { ip: ["1.1.1.1"], ns: ["ns.example"] },
          diff: { ipAdded: [], ipRemoved: [], nsAdded: [], nsRemoved: [] },
        },
      }),
    )
    expect(history.some((line) => line.includes("1.1.1.1") && line.includes("ns.example"))).toBe(true)

    const vantage = checkDetailLines(
      check({
        id: "host_vantage",
        details: {
          reason: "vantage_same",
          signalType: "informational",
          vantage: {
            a: { ips: ["1.1.1.1"], fingerprint: "aa:bb" },
            b: { ips: ["1.1.1.1"], fingerprint: null },
          },
        },
      }),
    )
    expect(vantage.some((line) => line.includes("1.1.1.1") && line.includes("aa:bb"))).toBe(true)
  })

  it("keeps secret bodies out of public details", () => {
    const details = publicCheckDetails({
      reason: "js_secrets_hit",
      findings: [{ kind: "aws_aki", scriptPath: "/app.js", secret: "AKIAIOSFODNN7EXAMPLE" }],
      evidence: [{ html: "<script>secret</script>" }],
      html: "<html>secret</html>",
      body: "AKIAIOSFODNN7EXAMPLE",
    })
    expect(details.reason).toBe("js_secrets_hit")
    expect(details.findings).toBeUndefined()
    expect(details.evidence).toBeUndefined()
    expect(JSON.stringify(details)).not.toContain("AKIA")
    expect(JSON.stringify(details)).not.toContain("<script>")
  })
})

describe("export check details", () => {
  it("includes redacted facts on each exported check", () => {
    const payload = scanResultToExportPayload({
      domain: "example.com",
      scanMode: "hybrid",
      checks: [check()],
    })
    const exported = (payload.checks as Array<Record<string, unknown>>)[0]
    expect(exported?.reason).toBe("dns_address_present")
    expect(exported?.details).toMatchObject({
      reason: "dns_address_present",
      ipRecords: ["1.1.1.1", "1.0.0.1"],
    })
    expect(scanResultToJson({ domain: "example.com", checks: [check()] })).toContain("1.0.0.1")
  })

  it("prints nested facts in Markdown", () => {
    const markdown = scanResultToMarkdown({
      domain: "example.com",
      checks: [
        check({
          id: "dns_history_compare",
          details: {
            signalType: "informational",
            current: { ip: ["9.9.9.9"], ns: ["ns.example"] },
          },
        }),
      ],
    })
    expect(markdown).toContain("9.9.9.9")
    expect(markdown).toContain("ns.example")
  })

  it("keeps the CT baseline of an account out of opened rows and exports", () => {
    const details = { reason: "ct_cert_unavailable", provider: "crtsh", baseline: { values: ["private-history"] }, hostSince: { "a.example.com": "2026" } }
    expect(JSON.stringify(publicCheckDetails(details))).not.toContain("private-history")
    const lines = checkDetailLines({ id: "dns_ct_watch", category: "DNS", name: "CT", priority: "low", status: "done", issueCount: 0, severity: "ok", summary: "", details })
    expect(lines.join(" ")).not.toContain("private-history")
    expect(lines).toContain("provider: crtsh")
  })
})
