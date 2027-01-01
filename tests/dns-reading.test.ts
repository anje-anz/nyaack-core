import { beforeEach, describe, expect, it, vi } from "vitest"

const dns = vi.hoisted(() => ({ resolve4: vi.fn(), resolve6: vi.fn(), resolveNs: vi.fn() }))
vi.mock("node:dns/promises", async (original) => ({ ...(await original<typeof import("node:dns/promises")>()), ...dns }))

import { dnsSnapshotToKeep, withAccountHistory } from "../src/account-history"
import { runDnsChecks } from "../src/checks/dns"
import { CHECK_DEFINITIONS } from "../src/checks/index"
import type { DnsSnapshot, ScanCheckResult, ScanResult, ScanRuntimeContext } from "../src/types"

const KNOWN: DnsSnapshot = { ip: ["192.0.2.1", "2001:db8::1"], ns: ["ns1.example.net", "ns2.example.net"] }

const refuse = (code: string) => () => Promise.reject(Object.assign(new Error(`query ${code}`), { code }))
const answer = (records: string[]) => () => Promise.resolve(records)

async function read(previous: DnsSnapshot | null = KNOWN, domain = "example.com") {
  const cache = new Map<string, unknown>()
  if (previous) cache.set("dns.previousSnapshot", previous)
  const ctx = { domain, hostname: domain, targetUrl: `https://${domain}/`, startedAt: 0, cache, scanMode: "passive" } as unknown as ScanRuntimeContext
  const base = Object.fromEntries(
    CHECK_DEFINITIONS.map((item) => [item.id, { ...item, status: "pending", issueCount: 0, severity: "ok", summary: "" } as ScanCheckResult])
  )
  const checks = [...(await runDnsChecks(ctx, base))]
  const find = (id: string) => checks.find((item) => item.id === id)
  return { checks, address: find("dns_a_record"), ns: find("dns_nameserver"), history: find("dns_history_compare") }
}

beforeEach(() => {
  dns.resolve4.mockImplementation(answer(["192.0.2.1"]))
  dns.resolve6.mockImplementation(answer(["2001:db8::1"]))
  dns.resolveNs.mockImplementation(answer(["ns2.example.net", "ns1.example.net"]))
})

describe("a DNS server that does not answer", () => {
  it.each(["ETIMEOUT", "ESERVFAIL", "EREFUSED", "ECONNREFUSED"])("is not a change: %s everywhere", async (code) => {
    for (const query of Object.values(dns)) query.mockImplementation(refuse(code))
    const { checks, address, history } = await read()
    expect(address?.details?.reason).toBe("dns_a_failed")
    expect(history?.issueCount).toBe(0)
    expect(history?.details?.reason).toBe("dns_history_unavailable")
    expect(dnsSnapshotToKeep(checks)).toBeNull()
  })

  it.each([
    ["resolve4", "a"],
    ["resolve6", "aaaa"],
    ["resolveNs", "ns"],
  ] as const)("keeps the last known value when only %s fails", async (query, family) => {
    dns[query].mockImplementation(refuse("ETIMEOUT"))
    const { checks, history } = await read()
    expect(history?.issueCount).toBe(0)
    expect(history?.details?.unread).toEqual([family])
    expect(dnsSnapshotToKeep(checks)).toEqual(KNOWN)
  })

  it("still names the change it could read", async () => {
    dns.resolve4.mockImplementation(answer(["192.0.2.99"]))
    dns.resolve6.mockImplementation(refuse("ETIMEOUT"))
    const { checks, history } = await read()
    expect(history?.issueCount).toBe(1)
    expect(history?.details?.diff).toEqual({ ipAdded: ["192.0.2.99"], ipRemoved: ["192.0.2.1"], nsAdded: [], nsRemoved: [] })
    expect(dnsSnapshotToKeep(checks)?.ip).toEqual(["192.0.2.99", "2001:db8::1"])
  })

  it("does not start a baseline from half a reading", async () => {
    dns.resolve6.mockImplementation(refuse("ETIMEOUT"))
    const { checks, history } = await read(null)
    expect(history?.details).toMatchObject({ reason: "dns_history_first", baselineCreated: false })
    expect(dnsSnapshotToKeep(checks)).toBeNull()
  })

  it("does not compare the apex nameservers with those of a name that did not answer", async () => {
    dns.resolveNs.mockImplementation((name: string) =>
      name === "example.com" ? Promise.resolve(["ns.apex.net"]) : refuse("ETIMEOUT")()
    )
    const { checks, ns, history } = await read(KNOWN, "shop.example.com")
    expect(ns?.details?.nsRecords).toEqual(["ns.apex.net"])
    expect(history?.issueCount).toBe(0)
    expect(dnsSnapshotToKeep(checks)?.ns).toEqual(KNOWN.ns)
  })
})

describe("a DNS server that answers", () => {
  it("counts a name that is really gone", async () => {
    for (const query of Object.values(dns)) query.mockImplementation(refuse("ENOTFOUND"))
    const { checks, address, ns, history } = await read()
    expect(address?.details?.reason).toBe("dns_address_missing")
    expect(ns?.details?.reason).toBe("dns_ns_missing")
    expect(history?.issueCount).toBe(2)
    expect(dnsSnapshotToKeep(checks)).toEqual({ ip: [], ns: [] })
  })

  it("counts IPv6 that was removed", async () => {
    dns.resolve6.mockImplementation(refuse("ENODATA"))
    const { history } = await read()
    expect(history?.details?.diff).toMatchObject({ ipRemoved: ["2001:db8::1"] })
  })

  it("uses the apex nameservers for a subdomain without its own", async () => {
    dns.resolveNs.mockImplementation((name: string) =>
      name === "example.com" ? Promise.resolve(KNOWN.ns) : refuse("ENODATA")()
    )
    const { ns, history } = await read(KNOWN, "shop.example.com")
    expect(ns?.details?.fallbackUsed).toBe(true)
    expect(history?.details?.reason).toBe("dns_history_stable")
    expect(history?.details?.unread).toBeUndefined()
  })

  it("stores the first full reading", async () => {
    const { checks } = await read(null)
    expect(dnsSnapshotToKeep(checks)).toEqual({ ip: KNOWN.ip, ns: ["ns2.example.net", "ns1.example.net"] })
  })
})

describe("a shared result compared with the account's own history", () => {
  const rebuilt = (checks: ScanCheckResult[]) =>
    withAccountHistory({ domain: "example.com", scanMode: "hybrid", checks } as unknown as ScanResult, {
      previousDns: KNOWN,
      previousCt: { subdomains: null, watch: null },
    }).checks

  it("remembers what the shared result did not read", async () => {
    dns.resolve6.mockImplementation(refuse("ETIMEOUT"))
    const checks = rebuilt((await read(null)).checks)
    expect(checks.find((item) => item.id === "dns_history_compare")?.issueCount).toBe(0)
    expect(dnsSnapshotToKeep(checks)).toEqual(KNOWN)
  })

  it("does not read a check that was not run as an empty answer", async () => {
    const { checks } = await read(null)
    const partial = checks.map((item) =>
      item.id === "dns_a_record" || item.id === "dns_nameserver" ? { ...item, details: { reason: "not_requested" } } : item
    )
    expect(dnsSnapshotToKeep(rebuilt(partial))).toBeNull()
  })
})
