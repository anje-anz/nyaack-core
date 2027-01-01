import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { CT_BUDGET_MS, lookupCrtshCertIds, lookupCrtshHosts, resetCrtshState } from "../src/crtsh"

const rows = [{ common_name: "example.com", name_value: "example.com\nwww.example.com", serial_number: "0a", entry_timestamp: "2026-01-01" }]
const answer = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })

describe("crt.sh budget", () => {
  beforeEach(() => {
    vi.useFakeTimers()
    resetCrtshState()
  })
  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  it("asks for the apex once when certificates and the host fallback both need it", async () => {
    const urls: string[] = []
    vi.stubGlobal("fetch", async (url: string) => {
      urls.push(decodeURIComponent(url))
      return url.includes("%25.") ? answer({}, 400) : answer(rows)
    })
    const cache = new Map<string, unknown>()
    const [ids, hosts] = await Promise.all([lookupCrtshCertIds(cache, "example.com"), lookupCrtshHosts(cache, "example.com")])
    expect(ids).toEqual(["0a"])
    expect(hosts).toMatchObject({ wildcardFailed: true, hosts: ["example.com", "www.example.com"] })
    expect(urls.filter((url) => url.includes("q=example.com"))).toHaveLength(1)
  })

  it("shares an answer with the next scan", async () => {
    const fetched = vi.fn(async () => answer(rows))
    vi.stubGlobal("fetch", fetched)
    await lookupCrtshCertIds(new Map(), "example.com")
    await lookupCrtshCertIds(new Map(), "example.com")
    expect(fetched).toHaveBeenCalledTimes(1)
  })

  it("stops at the budget when crt.sh never answers", async () => {
    vi.stubGlobal("fetch", () => new Promise(() => undefined))
    const started = Date.now()
    const outcome = lookupCrtshHosts(new Map(), "example.com").catch((error: Error) => error.message)
    await vi.advanceTimersByTimeAsync(CT_BUDGET_MS)
    expect(await outcome).toBe("crtsh_timeout")
    expect(Date.now() - started).toBeLessThanOrEqual(CT_BUDGET_MS)
  })

  it("pauses after repeated failures instead of making every scan wait", async () => {
    const fetched = vi.fn(async () => answer({}, 400))
    vi.stubGlobal("fetch", fetched)
    for (const host of ["a.com", "b.com", "c.com", "d.com"]) await lookupCrtshCertIds(new Map(), host).catch(() => undefined)
    await expect(lookupCrtshCertIds(new Map(), "e.com")).rejects.toThrow("crtsh_paused")
    expect(fetched).toHaveBeenCalledTimes(4)
  })
})
