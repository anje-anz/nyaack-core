import { DnsClass, DnsRecord, MockChain, RrSet, SecurityStatus, dnssecLookUp } from "@relaycorp/dnssec"
import { describe, expect, it } from "vitest"

import { compileAreaScore } from "../src/area-scores"
import {
  dnssecChainOutcome,
  encodeDnssecQuery,
  fillDnssecChainCheck,
} from "../src/checks/dnssec-chain"
import type { ScanCheckResult } from "../src/types"

function blank(): ScanCheckResult {
  return {
    id: "dnssec_validation",
    category: "DNS",
    name: "Catena DNSSEC",
    priority: "medium",
    status: "pending",
    issueCount: 0,
    severity: "ok",
    summary: "",
  }
}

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

describe("dnssec chain", () => {
  it("asks the resolver for signatures and does not score a chain that did not close", () => {
    const query = encodeDnssecQuery("example.com", 6)
    expect(query.readUInt16BE(2)).toBe(0x0110)
    expect(query.readUInt16BE(4)).toBe(1)
    expect(query.readUInt16BE(10)).toBe(1)
    expect(query.subarray(query.length - 11).readUInt16BE(1)).toBe(41)
    expect(query.subarray(query.length - 11).readUInt16BE(7)).toBe(0x8000)
  })

  it("keeps an unsigned or unfinished chain off the host minimum", () => {
    for (const status of [SecurityStatus.SECURE, SecurityStatus.INSECURE, SecurityStatus.INDETERMINATE]) {
      const outcome = dnssecChainOutcome(status)
      const compiled = compileAreaScore([
        hostOk(),
        {
          ...blank(),
          status: "done",
          issueCount: outcome.issueCount,
          severity: outcome.severity,
          details: { reason: outcome.reason, signalType: outcome.signalType },
        },
      ])
      expect(compiled.score).toBe(100)
      expect(compiled.areas.find((area) => area.id === "host")?.score).toBe(100)
    }

    const bogus = dnssecChainOutcome(SecurityStatus.BOGUS)
    const voted = compileAreaScore([
      hostOk(),
      {
        ...blank(),
        status: "done",
        issueCount: bogus.issueCount,
        severity: bogus.severity,
        details: { reason: bogus.reason, signalType: bogus.signalType },
      },
    ])
    expect(bogus.reason).toBe("dnssec_bogus")
    expect(voted.score).toBe(98)
    expect(voted.areas.find((area) => area.id === "host")?.score).toBe(98)
  })

  it("reads a locally signed chain and a broken one", async () => {
    const record = new DnsRecord("example.com.", "TXT", DnsClass.IN, 42, "nyaack")
    const question = record.makeQuestion()
    const rrset = RrSet.init(question, [record])
    const mockChain = await MockChain.generate("example.com.")

    const secure = mockChain.generateFixture(rrset, SecurityStatus.SECURE)
    const secureResult = await dnssecLookUp(question, secure.resolver, { trustAnchors: secure.trustAnchors })
    expect(dnssecChainOutcome(secureResult.status).reason).toBe("dnssec_chain_secure")
    expect(dnssecChainOutcome(secureResult.status).issueCount).toBe(0)

    const broken = mockChain.generateFixture(rrset, SecurityStatus.BOGUS)
    const brokenResult = await dnssecLookUp(question, broken.resolver, { trustAnchors: broken.trustAnchors })
    expect(dnssecChainOutcome(brokenResult.status).reason).toBe("dnssec_bogus")
    expect(dnssecChainOutcome(brokenResult.status).issueCount).toBe(1)
  })

  it("records an unfinished chain when the resolver fails", async () => {
    const item = await fillDnssecChainCheck(blank(), "example.com", async () => {
      throw new Error("dnssec_timeout")
    })
    expect(item.status).toBe("done")
    expect(item.details?.reason).toBe("dnssec_indeterminate")
    expect(item.issueCount).toBe(0)
    expect(item.severity).toBe("ok")
    expect(item.details?.queriedDomain).toBe("example.com")
  })

  it("does not walk a zone that has no DS", async () => {
    let called = false
    const item = await fillDnssecChainCheck(
      blank(),
      "nyaack.app",
      async () => {
        called = true
        throw new Error("should not query")
      },
      false
    )
    expect(called).toBe(false)
    expect(item.details?.reason).toBe("dnssec_insecure")
    expect(item.issueCount).toBe(0)
  })
})
