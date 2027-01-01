import { describe, expect, it } from "vitest"

import { compileAreaScore } from "../src/area-scores"
import { classifyCheckOutcome, displayOutcome } from "../src/check-presentation"
import { buildDeepReport } from "../src/deep-report"
import { judgeDeepReading, siteOfHost, type DeepProfileObservation } from "../src/deep-verdict"
import { deriveRuntimeSecurityStatus } from "../src/runner"

const PROFILE_IDS = ["human_desktop", "googlebot_desktop", "mobile_bot"]

function profile(id: string, overrides: Partial<DeepProfileObservation> = {}): DeepProfileObservation {
  return {
    id,
    initialUrl: "https://example.com/",
    finalUrl: "https://example.com/",
    title: "Example",
    documentStatus: 200,
    botWallKind: null,
    botWallResolved: true,
    externalHosts: [],
    errorResponseCount: 0,
    scriptSignals: { evalLikeCount: 0, decodeCount: 0, dynamicImportCount: 0, inlineScriptCount: 0 },
    serviceWorkerRegistrationCount: null,
    behaviorSignals: { dialogCount: 0, popupCount: 0, windowOpenCount: 0 },
    ...overrides,
  }
}

function everywhere(overrides: Partial<DeepProfileObservation>) {
  return { checkedUrl: "https://example.com/", profiles: PROFILE_IDS.map((id) => profile(id, overrides)) }
}

const scripts = (overrides: Partial<DeepProfileObservation["scriptSignals"]>) => ({
  scriptSignals: { evalLikeCount: 0, decodeCount: 0, dynamicImportCount: 0, inlineScriptCount: 0, ...overrides },
})

describe("one verdict for the deep reading", () => {
  it("records ordinary traits without a finding, even in all three profiles", () => {
    const verdict = judgeDeepReading(
      everywhere({
        ...scripts({ inlineScriptCount: 172, dynamicImportCount: 90, decodeCount: 4 }),
        errorResponseCount: 6,
        externalHosts: Array.from({ length: 30 }, (_, index) => `cdn${index}.example.net`),
      })
    )
    expect(verdict.signals).toEqual([])
    expect(Object.values(verdict.checks).every((check) => check.issueCount === 0 && check.severity === "ok")).toBe(true)
    expect(verdict.notes).toEqual([
      "runtime_error_responses",
      "runtime_external_host_spike",
      "runtime_inline_script_peak",
      "runtime_dynamic_import_peak",
      "runtime_decode_calls",
    ])
    expect(verdict.runtimeSecurityStatus).toBe("clear")
  })

  it("asks to check eval once, not once per profile and once more in the summary row", () => {
    const { checks, runtimeSecurityStatus } = judgeDeepReading(everywhere(scripts({ evalLikeCount: 3 })))
    expect(checks.security_runtime_injected_script.severity).toBe("warning")
    expect(checks.security_deep_flow_analysis).toMatchObject({ issueCount: 0, details: { reason: "deep_flow_one_signal" } })
    expect(Object.values(checks).reduce((sum, check) => sum + check.issueCount, 0)).toBe(1)
    expect(runtimeSecurityStatus).toBe("investigate")
  })

  it("names one shared host once, however many profiles asked for it", () => {
    const { checks } = judgeDeepReading(everywhere({ externalHosts: ["pastebin.com", "cdn.example.net"] }))
    expect(checks.security_runtime_supply_chain.severity).toBe("warning")
    expect(checks.security_runtime_supply_chain.details.suspiciousHosts).toEqual(["pastebin.com"])
    expect(judgeDeepReading(everywhere({ externalHosts: ["notpages.dev", "pastebin.com.example.net"] })).signals).toEqual([])
  })

  it("does not accuse a site on a shared host of loading itself", () => {
    const own = { initialUrl: "https://shop.pages.dev/", finalUrl: "https://shop.pages.dev/" }
    const read = (externalHosts: string[]) =>
      judgeDeepReading({ checkedUrl: "https://shop.pages.dev/", profiles: [profile("human_desktop", { ...own, externalHosts })] })
    expect(read(["shop.pages.dev"]).signals).toEqual([])
    expect(read(["other.pages.dev"]).signals).toEqual(["runtime_shared_host_dependency"])
  })

  it("is critical when two different signals meet, and the reader sees it", () => {
    const verdict = judgeDeepReading(everywhere({ ...scripts({ evalLikeCount: 1 }), externalHosts: ["evil.workers.dev"] }))
    const flow = verdict.checks.security_deep_flow_analysis
    expect(flow).toMatchObject({ severity: "critical", details: { reason: "deep_flow_corroborated" } })
    expect(verdict.runtimeSecurityStatus).toBe("critical")

    const check = {
      id: "security_deep_flow_analysis",
      category: "Flow",
      name: "deep",
      priority: "high",
      status: "done",
      ...flow,
    } as const
    expect(displayOutcome(check)).toBe("critical")
    expect(compileAreaScore([check]).risk).toBe("WARNING")
    expect(deriveRuntimeSecurityStatus([check])).toBe("critical")
  })

  it("tells a late redirect to another site from a move inside the same one", () => {
    const away = judgeDeepReading(everywhere({ finalUrl: "https://evil.example.net/" }))
    expect(away.signals).toEqual(["runtime_cross_site_late_redirect"])
    expect(away.checks.security_runtime_late_redirect.severity).toBe("warning")

    const inside = judgeDeepReading(everywhere({ finalUrl: "https://www.example.com/en" }))
    expect(inside.signals).toEqual([])
    expect(inside.notes).toContain("runtime_same_site_late_redirect")
  })

  it("counts a redirect that only bots get, and its destination, as one fact", () => {
    const verdict = judgeDeepReading({
      checkedUrl: "https://example.com/",
      profiles: [
        profile("human_desktop"),
        profile("googlebot_desktop", { finalUrl: "https://evil.pages.dev/", externalHosts: ["evil.pages.dev"] }),
      ],
    })
    expect(verdict.signals).toEqual(["runtime_cross_site_late_redirect"])
    expect(verdict.checks.security_deep_flow_analysis.severity).toBe("ok")
  })

  it("flags profiles the server sends to different sites", () => {
    const elsewhere = { initialUrl: "https://evil.example.net/", finalUrl: "https://evil.example.net/" }
    const verdict = judgeDeepReading({
      checkedUrl: "https://example.com/",
      profiles: [profile("human_desktop"), profile("googlebot_desktop", elsewhere)],
    })
    expect(verdict.checks.security_deep_flow_analysis).toMatchObject({
      severity: "warning",
      details: { reason: "deep_flow_suspicious" },
    })
    expect(verdict.runtimeSecurityStatus).toBe("investigate")
  })

  it("does not compare a refused bot with a served person", () => {
    const verdict = judgeDeepReading({
      checkedUrl: "https://example.com/",
      profiles: [
        profile("human_desktop"),
        profile("googlebot_desktop", {
          documentStatus: 403,
          initialUrl: "https://errors.example.net/",
          finalUrl: "https://errors.example.net/",
          title: "Forbidden",
        }),
      ],
    })
    expect(verdict.signals).toEqual([])
    expect(verdict.notes).toEqual(["runtime_document_error"])
  })

  it("says not read behind a wall, and never clean", () => {
    const { checks, notes } = judgeDeepReading(
      everywhere({ botWallKind: "cloudflare_challenge", botWallResolved: false, behaviorSignals: undefined })
    )
    for (const [id, verdict] of Object.entries(checks)) {
      const check = { id, category: "Flow", name: id, priority: "high", status: "done", ...verdict } as const
      expect(classifyCheckOutcome(check)).toBe("skipped")
      expect(verdict.issueCount).toBe(0)
    }
    expect(notes).toEqual(["runtime_bot_wall_unresolved"])
  })

  it("still reads the profiles that passed when one is stopped", () => {
    const verdict = judgeDeepReading({
      checkedUrl: "https://example.com/",
      profiles: [profile("human_desktop", scripts({ evalLikeCount: 1 })), profile("mobile_bot", { botWallResolved: false })],
    })
    expect(verdict.signals).toEqual(["runtime_eval_like"])
  })

  it("says not read when every answer is an error, but keeps a signal found there", () => {
    const failed = judgeDeepReading(everywhere({ documentStatus: 500 }))
    expect(failed.checks.security_runtime_injected_script.details.reason).toBe("deep_flow_fetch_failed")
    expect(failed.checks.security_runtime_behavior.details.reason).toBe("deep_flow_fetch_failed")

    const kit = judgeDeepReading(everywhere({ documentStatus: 404, ...scripts({ evalLikeCount: 1 }) }))
    expect(kit.checks.security_runtime_injected_script.severity).toBe("warning")
  })

  it("keeps dialogs and popups as something to check", () => {
    const { checks, signals } = judgeDeepReading(
      everywhere({ behaviorSignals: { dialogCount: 1, popupCount: 0, windowOpenCount: 0 } })
    )
    expect(checks.security_runtime_behavior).toMatchObject({
      severity: "warning",
      details: { reason: "runtime_behavior_observed", source: "playwright_runtime" },
    })
    expect(signals).toEqual([])
  })

  it("tells sites apart by who controls the name", () => {
    expect(siteOfHost("www.example.com")).toBe("example.com")
    expect(siteOfHost("www.shop.co.uk")).toBe("shop.co.uk")
    expect(siteOfHost("a.shop.com.tr")).toBe("shop.com.tr")
    expect(siteOfHost("x.a.pages.dev")).toBe("a.pages.dev")
  })
})

describe("the hosted report", () => {
  it("gives the same verdict as the reading it was built from", () => {
    const observation = everywhere({ ...scripts({ evalLikeCount: 2 }), externalHosts: ["evil.workers.dev"] })
    const report = buildDeepReport([{ artifact_type: "script_graph", payload: observation }])
    const direct = judgeDeepReading(observation)
    for (const check of report.checks) {
      const own = direct.checks[check.id as keyof typeof direct.checks]
      expect({ issueCount: check.issueCount, severity: check.severity, reason: check.details?.reason }).toEqual({
        issueCount: own.issueCount,
        severity: own.severity,
        reason: own.details.reason,
      })
    }
    expect(report.runtimeSecurityStatus).toBe("critical")
  })

  it("reads artifacts saved before hosts and statuses were recorded", () => {
    const report = buildDeepReport([
      {
        artifact_type: "script_graph",
        payload: {
          checkedUrl: "https://example.com/",
          suspiciousSignals: ["runtime_error_responses", "runtime_external_host_spike"],
          profiles: [
            {
              id: "human_desktop",
              initialUrl: "https://example.com/",
              finalUrl: "https://example.com/",
              scriptSignals: { evalLikeCount: 0, dynamicImportCount: 0, inlineScriptCount: 81 },
            },
          ],
        },
      },
      {
        artifact_type: "network_trace",
        payload: [
          {
            id: "human_desktop",
            requests: [{ url: "https://example.com/" }, { url: "https://pastebin.com/raw/a" }],
            responses: [{ url: "https://example.com/api", status: 401 }],
          },
        ],
      },
    ])
    expect(report.suspiciousSignals).toEqual(["runtime_shared_host_dependency"])
    expect(report.notes).toEqual(["runtime_error_responses", "runtime_inline_script_peak"])
  })

  it("does not call a missing recording clean", () => {
    const report = buildDeepReport([])
    expect(report.checks.every((check) => check.details?.reason === "deep_flow_fetch_failed")).toBe(true)
  })
})
