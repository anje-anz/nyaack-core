import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { resetCertSpotterState } from "../src/certspotter"
import { compareCertWatch } from "../src/checks/ct-watch"
import { resetCrtshState } from "../src/crtsh"
import { freshHosts, hostBaseline } from "../src/ct-history"
import { configureCtIndex, keepEveryEntry } from "../src/ct-index"
import { lookupCtCerts, lookupCtHosts } from "../src/ct-sources"

const ago = (days: number) => new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString()
const good = { since: ago(60), current: true }

type Answers = { names?: unknown; certificates?: unknown; outside?: "down" | "up" }

/** Answers for the index and for the outside archives. Returns every address asked. */
function network(answers: Answers) {
  const asked: URL[] = []
  const headers: Headers[] = []
  vi.stubGlobal("fetch", async (input: string, init?: RequestInit) => {
    const url = new URL(input)
    asked.push(url)
    headers.push(new Headers(init?.headers))
    if (url.hostname === "index.test") {
      const body = url.pathname === "/v1/names" ? answers.names : answers.certificates
      return body ? Response.json(body) : new Response("{}", { status: 503 })
    }
    if (answers.outside !== "up") return new Response("{}", { status: 403 })
    if (url.hostname !== "api.certspotter.com" || url.searchParams.has("after")) return Response.json([])
    return Response.json([{ id: "1", dns_names: ["example.com", "full.example.com"], serial_number: "0f", not_before: ago(40) }])
  })
  return { asked, headers, outside: () => asked.filter((url) => url.hostname !== "index.test") }
}

const hostsRow = (readDaysAgo: number) => ({
  reason: "ct_hosts_sampled",
  provider: "cert_spotter",
  hostsSeenList: ["example.com", "old.example.com"],
  hostSince: { "old.example.com": ago(90) },
  readAt: ago(readDaysAgo),
})
const certsRow = (readDaysAgo: number) => ({
  reason: "ct_cert_baseline",
  provider: "cert_spotter",
  certIds: ["0aa"],
  certIssuedAt: { "0aa": ago(50) },
  readAt: ago(readDaysAgo),
})
const cacheWith = (previous: Record<string, unknown>) => new Map<string, unknown>([["ct.previous", previous]])
const names = (...list: string[]) => list.map((name) => ({ name, firstSeen: ago(0.5) }))

beforeEach(() => {
  resetCertSpotterState()
  resetCrtshState()
  configureCtIndex(() => ({ url: "https://index.test/", token: "key" }))
})
afterEach(() => {
  configureCtIndex(() => null)
  vi.unstubAllGlobals()
})

describe("hosts with our own index", () => {
  it("adds the news to the last full list, without asking outside", async () => {
    const net = network({ names: { coverage: good, truncated: false, names: names("new.example.com", "old.example.com", "*.example.com", "example.org") } })
    const previous = hostsRow(2)
    const cache = cacheWith({ subdomains: previous })
    const answer = await lookupCtHosts(cache, "example.com")
    expect(answer).toMatchObject({ provider: "nyaack_index", hosts: ["new.example.com", "example.com", "old.example.com"], fullReadAt: previous.readAt })
    expect(freshHosts({ hosts: answer.hostsSeenList, provider: answer.provider, since: answer.hostSince }, hostBaseline(previous))).toEqual(["new.example.com"])
    expect(await lookupCtHosts(cache, "example.com")).toBe(answer)
    expect(net.outside()).toEqual([])
    expect(net.asked).toHaveLength(1)
    expect(net.headers[0].get("authorization")).toBe("Bearer key")
  })

  it("reads the full archive again after a week", async () => {
    const net = network({ names: { coverage: good, names: [] }, outside: "up" })
    const answer = await lookupCtHosts(cacheWith({ subdomains: hostsRow(8) }), "example.com")
    expect(answer.provider).toBe("cert_spotter")
    expect(net.asked.some((url) => url.hostname === "index.test")).toBe(false)
  })

  it.each([
    ["is late", { coverage: { ...good, current: false }, names: [] }],
    ["started after the last read", { coverage: { ...good, since: ago(1) }, names: [] }],
    ["gives a cut list", { coverage: good, truncated: true, names: [] }],
    ["does not answer", undefined],
  ])("goes outside when the index %s", async (_, body) => {
    network({ names: body, outside: "up" })
    expect((await lookupCtHosts(cacheWith({ subdomains: hostsRow(2) }), "example.com")).provider).toBe("cert_spotter")
  })

  it("says from when it knows, if a first scan finds every archive down", async () => {
    network({ names: { coverage: good, names: names("a.example.com") } })
    expect(await lookupCtHosts(cacheWith({}), "example.com")).toMatchObject({ hosts: ["a.example.com"], recentSince: good.since })
    network({ names: { coverage: good, names: [] } })
    await expect(lookupCtHosts(cacheWith({}), "example.org")).rejects.toThrow("ct_index_no_baseline")
  })

  it("never takes a partial list for a full one", async () => {
    network({ names: { coverage: good, names: names("new.example.com") }, outside: "up" })
    const partial = { ...hostsRow(1), recentOnly: true }
    expect((await lookupCtHosts(cacheWith({ subdomains: partial }), "example.com")).provider).toBe("cert_spotter")
  })
})

describe("certificates with our own index", () => {
  const cert = (serial: string, notBefore: string) => ({ serial, notBefore, firstSeen: ago(0.5) })

  it("finds a new certificate even when its start date is old", async () => {
    const net = network({ certificates: { coverage: good, unread: 0, certificates: [cert("aa", ago(50)), cert("bb", ago(30))] } })
    const previous = certsRow(2)
    const answer = await lookupCtCerts(cacheWith({ watch: previous }), "example.com")
    expect(answer).toMatchObject({ provider: "nyaack_index", certIds: ["bb", "0aa"] })
    const { outcome, details } = compareCertWatch({ ...answer, readAt: ago(0), served: null }, previous)
    expect(outcome).toMatchObject({ reason: "ct_cert_new", newCertIds: ["bb"] })
    expect(net.asked[0].searchParams.get("exact")).toBe("true")

    const again = await lookupCtCerts(cacheWith({ watch: details }), "example.com")
    expect(compareCertWatch({ ...again, readAt: ago(0), served: null }, details).outcome.reason).toBe("ct_cert_unchanged")
  })

  it("goes outside when a certificate could not be read back", async () => {
    network({ certificates: { coverage: good, unread: 1, certificates: [] }, outside: "up" })
    expect((await lookupCtCerts(cacheWith({ watch: certsRow(2) }), "example.com")).provider).toBe("cert_spotter")
  })

  it("stands in when every outside archive is down", async () => {
    network({ certificates: { coverage: good, unread: 0, certificates: [cert("cc", ago(1))] } })
    expect(await lookupCtCerts(cacheWith({ watch: certsRow(9) }), "example.com")).toMatchObject({ provider: "nyaack_index", certIds: ["cc", "0aa"] })
  })
})

describe("the list of domains kept entry by entry", () => {
  it("is sent whole, with the key", async () => {
    const sent: RequestInit[] = []
    vi.stubGlobal("fetch", async (_: string, init: RequestInit) => {
      sent.push(init)
      return Response.json({ watched: 2 })
    })
    await keepEveryEntry(["example.com", "example.org"])
    expect(sent[0]).toMatchObject({ method: "PUT", body: '{"domains":["example.com","example.org"]}', headers: { authorization: "Bearer key" } })
  })
  it("says when the index refused it, and does nothing without an index", async () => {
    vi.stubGlobal("fetch", async () => new Response("{}", { status: 401 }))
    await expect(keepEveryEntry([])).rejects.toThrow("ct_index_http_401")
    configureCtIndex(() => null)
    await expect(keepEveryEntry([])).resolves.toBeUndefined()
  })
})

it("asks only outside when nobody configured an index", async () => {
  configureCtIndex(() => null)
  const net = network({ outside: "up" })
  expect((await lookupCtHosts(cacheWith({ subdomains: hostsRow(2) }), "example.com")).provider).toBe("cert_spotter")
  expect(net.asked.every((url) => url.hostname !== "index.test")).toBe(true)
})
