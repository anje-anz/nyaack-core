import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { lookupCertSpotter, resetCertSpotterState } from "../src/certspotter"
import { compareCertWatch } from "../src/checks/ct-watch"
import { certBaseline, freshHosts, hostBaseline } from "../src/ct-history"
import { firstAnswer } from "../src/ct-sources"

const LAST = "2026-12-20T00:00:00.000Z"
const facts = (certIds: string[] | null, provider: string, certIssuedAt: Record<string, string> = {}, served: { id: string; issuedAt: string } | null = null) =>
  ({ certIds, provider, certIssuedAt, readAt: "2026-12-30T00:00:00.000Z", served })

describe("first complete answer", () => {
  it("asks the backup at once when the first source fails", async () => {
    expect(await firstAnswer(async () => { throw new Error("down") }, async () => "backup", 60_000)).toBe("backup")
  })
  it("does not ask the backup when the first source answers", async () => {
    const backup = vi.fn(async () => "backup")
    expect(await firstAnswer(async () => "first", backup, 1)).toBe("first")
    await new Promise((resolve) => setTimeout(resolve, 10))
    expect(backup).not.toHaveBeenCalled()
  })
  it("asks the backup when the first source is slow, and names both failures", async () => {
    expect(await firstAnswer(() => new Promise<string>(() => undefined), async () => "backup", 5)).toBe("backup")
    await expect(firstAnswer(async () => { throw new Error("a") }, async () => { throw new Error("b") })).rejects.toThrow("a; b")
  })
})

describe("certificate comparison across sources", () => {
  const previous = { certIds: ["0aa"], provider: "crtsh", readAt: LAST }

  it("reads the same serial with or without leading zeros", () => {
    expect(compareCertWatch(facts(["aa"], "crtsh"), previous).outcome.reason).toBe("ct_cert_unchanged")
  })
  it("does not call an old certificate new because the source changed", () => {
    const old = compareCertWatch(facts(["aa", "bb"], "cert_spotter", { bb: "2026-06-01T00:00:00.000Z" }), previous)
    expect(old.outcome.reason).toBe("ct_cert_unchanged")
    const recent = compareCertWatch(facts(["aa", "cc"], "cert_spotter", { cc: "2026-12-25T00:00:00.000Z" }), previous)
    expect(recent.outcome).toMatchObject({ reason: "ct_cert_new", newCertIds: ["cc"] })
  })
  it("keeps the last good list through a failed read", () => {
    const failed = compareCertWatch(facts(null, "crtsh"), previous)
    expect(failed.outcome.reason).toBe("ct_cert_unavailable")
    expect(certBaseline(failed.details)).toEqual({ values: ["0aa"], provider: "crtsh", readAt: LAST })
    expect(compareCertWatch(facts(["aa", "dd"], "crtsh"), failed.details).outcome.newCertIds).toEqual(["dd"])
  })
  it("uses the served certificate when both sources are down, and says it once", () => {
    const served = { id: "ee", issuedAt: "2026-12-28T00:00:00.000Z" }
    const seen = compareCertWatch(facts(null, "crtsh", {}, served), previous)
    expect(seen.outcome).toMatchObject({ reason: "ct_cert_new", newCertIds: ["ee"] })
    expect(compareCertWatch(facts(null, "crtsh", {}, served), seen.details).outcome.reason).toBe("ct_cert_unavailable")
    expect(compareCertWatch(facts(null, "crtsh", {}, { ...served, id: "aa" }), previous).outcome.reason).toBe("ct_cert_unavailable")
  })
})

describe("host comparison", () => {
  it("compares full lists, not the first fifty", () => {
    const all = Array.from({ length: 60 }, (_, i) => `h${i}.example.com`)
    const baseline = hostBaseline({ hosts: all.slice(0, 50), hostsSeenList: all, provider: "crtsh", readAt: LAST })
    expect(freshHosts({ hosts: [...all].reverse(), provider: "crtsh", since: {} }, baseline)).toEqual([])
  })
  it("does not let an apex-only answer replace the last full list", () => {
    const full = { values: ["a.example.com", "b.example.com"], provider: "crtsh", readAt: LAST }
    expect(hostBaseline({ hosts: ["example.com"], wildcardFailed: true, baseline: full })).toEqual(full)
  })
})

describe("Cert Spotter", () => {
  beforeEach(() => resetCertSpotterState())
  afterEach(() => vi.unstubAllGlobals())
  const row = (id: string) => ({ id, dns_names: ["example.com", "*.example.com", "api.example.com"], serial_number: `a${id}`, not_before: "2026-12-01T00:00:00Z" })

  it("follows pages until the empty one and shares the answer", async () => {
    const urls: string[] = []
    vi.stubGlobal("fetch", async (url: string) => {
      urls.push(url)
      return new Response(JSON.stringify(url.includes("after=1") ? [] : [row("1")]))
    })
    const answer = await lookupCertSpotter("example.com", "example.com", Date.now() + 20_000)
    expect(answer.value).toMatchObject({ hosts: ["example.com", "api.example.com"], certIds: ["a1"] })
    expect((await lookupCertSpotter("example.com", "example.com", Date.now() + 20_000)).cached).toBe(true)
    expect(urls).toHaveLength(2)
  })
  it("refuses a cut list, because the newest certificates are the missing ones", async () => {
    let id = 0
    vi.stubGlobal("fetch", async () => new Response(JSON.stringify([row(String(++id))])))
    await expect(lookupCertSpotter("example.com", "example.com", Date.now() + 20_000)).rejects.toThrow("certspotter_truncated")
  })
  it("does not wait past the budget when asked to come back later", async () => {
    vi.stubGlobal("fetch", async () => new Response("{}", { status: 503, headers: { "retry-after": "50" } }))
    await expect(lookupCertSpotter("example.com", "example.com", Date.now() + 10_000)).rejects.toThrow("certspotter_http_503")
  })
})
