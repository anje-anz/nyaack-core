import { describe, expect, it } from "vitest"

import { CHECK_DEFINITIONS } from "../src/checks"
import { createCheckList, withCheckStart } from "../src/checks/progress"
import { mergeDeepFlowChecks } from "../src/deep-report"
import type { ScanCheckResult, ScanRuntimeContext } from "../src/types"

function makeCheck(id: string): ScanCheckResult {
  return {
    id,
    category: "SSL",
    name: id,
    priority: "high",
    status: "done",
    issueCount: 0,
    severity: "ok",
    summary: "ok",
  }
}

describe("check progress emit", () => {
  it("emits started on base access and finished on push, even if later checks finish first", () => {
    const started: string[] = []
    const finished: string[] = []
    const ctx: ScanRuntimeContext = {
      domain: "example.com",
      startedAt: Date.now(),
      cache: new Map(),
      onCheckStarted: (id) => started.push(id),
      onCheckFinished: (result) => finished.push(result.id),
    }
    const base = withCheckStart(ctx, {
      ssl_validity: makeCheck("ssl_validity"),
      ssl_expiry: makeCheck("ssl_expiry"),
    })
    const results = createCheckList(ctx)
    void base.ssl_expiry
    results.push({ ...base.ssl_expiry, summary: "first" })
    void base.ssl_validity
    results.push({ ...base.ssl_validity, summary: "second" })

    expect(started).toEqual(["ssl_expiry", "ssl_validity"])
    expect(finished).toEqual(["ssl_expiry", "ssl_validity"])
    expect(results.map((item) => item.id)).toEqual(["ssl_expiry", "ssl_validity"])
  })

  it("seeds a unique catalog for the live log", () => {
    const ids = CHECK_DEFINITIONS.map((definition) => definition.id)
    expect(ids.length).toBeGreaterThan(0)
    expect(new Set(ids).size).toBe(ids.length)
  })

  it("replaces deep flow checks by id without reshuffling the current list", () => {
    const current = [makeCheck("ssl_validity"), makeCheck("security_deep_flow_analysis")]
    const updated = mergeDeepFlowChecks(current, [
      { ...makeCheck("security_deep_flow_analysis"), summary: "deep" },
      makeCheck("security_runtime_late_redirect"),
    ])
    expect(updated.map((item) => item.id)).toEqual([
      "ssl_validity",
      "security_deep_flow_analysis",
      "security_runtime_late_redirect",
    ])
    expect(updated[1]?.summary).toBe("deep")
  })
})
