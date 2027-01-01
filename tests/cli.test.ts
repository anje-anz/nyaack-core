import { afterEach, describe, expect, it, vi } from "vitest"

import { CHECK_DEFINITIONS } from "../src/checks"
import { READ_PROOF, exitCode, main, report } from "../src/cli"
import { configureServices } from "../src/services"
import { aggregateThreatIntel } from "../src/threat-intel"
import type { ScanCheckResult, ScanResult } from "../src/types"

const check = (id: string, over: Partial<ScanCheckResult> = {}) =>
  ({ id, name: id, category: "Status", status: "done", severity: "ok", issueCount: 0, summary: "fine", details: {}, ...over }) as ScanCheckResult
const result = (...checks: ScanCheckResult[]) => ({ domain: "example.com", scanMode: "hybrid", checks }) as ScanResult

afterEach(() => {
  configureServices(() => ({}))
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe("exit code", () => {
  const warning = check("a", { severity: "warning", issueCount: 1 })

  it("is 1 only at the chosen level or above", () => {
    const scan = result(check("hosting_ip"), warning)
    expect(exitCode(scan, undefined)).toBe(0)
    expect(exitCode(scan, "critical")).toBe(0)
    expect(exitCode(scan, "warning")).toBe(1)
  })
  it("does not count what was not read", () => {
    expect(exitCode(result(check("hosting_ip"), { ...warning, status: "failed" }), "warning")).toBe(0)
  })
  it("is 2 when nothing could be read", () => {
    const failed = { status: "failed", severity: "critical", issueCount: 1 } as const
    expect(exitCode(result(check("hosting_ip", failed), check("status_code", failed)), "critical")).toBe(2)
  })
  it("looks at checks that exist", () => {
    expect(CHECK_DEFINITIONS.map((item) => item.id)).toEqual(expect.arrayContaining(READ_PROOF))
  })
  it("is 2 for options it does not know", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined)
    expect(await main(["example.com", "--fail-on", "anything"])).toBe(2)
    expect(await main(["example.com", "--deep"])).toBe(2)
    expect(await main([])).toBe(2)
  })
})

it("keeps what a site writes from redrawing the terminal", () => {
  const text = report(result(check("x", { severity: "warning", issueCount: 1, summary: "a\u001b[2Jb\nc" })))
  expect(text).toContain("x: a [2Jb c")
})

it("asks no threat list until someone configures one", async () => {
  const fetch = vi.fn()
  vi.stubGlobal("fetch", fetch)
  const answer = await aggregateThreatIntel({ domain: "example.com", startedAt: 0, cache: new Map() }, "https://example.com/")
  expect(fetch).not.toHaveBeenCalled()
  expect(answer.signals.map((signal) => signal.provenance.source)).toEqual(["not_configured", "not_configured"])
})
