import { describe, expect, it } from "vitest"

import {
  constellationGraph,
  constellationNamedPending,
  constellationNeighbors,
  countNamedBySource,
  countNamedInventory,
  ctCoverage,
  faceNeighbors,
  namedNeighbors,
  neighborMatchesQuery,
} from "../src/named-neighbors"
import type { OriginPortrait } from "../src/portrait"
import type { ScanCheckResult } from "../src/types"

function portrait(overrides: Partial<OriginPortrait> = {}): OriginPortrait {
  return {
    kind: "custom_origin",
    reason: "portrait_custom_origin",
    subject: "origin",
    hostname: "nyaack.app",
    targetUrl: "https://nyaack.app/",
    pathname: "/",
    platform: "Unknown",
    architecture: "static-or-unknown",
    silhouette: "undeclared",
    occlusion: "none",
    evidence: [],
    confidence: "medium",
    ...overrides,
  }
}

function check(overrides: Partial<ScanCheckResult> & { id: string }): ScanCheckResult {
  return {
    category: "Redirect",
    name: overrides.id,
    priority: "high",
    status: "done",
    issueCount: 0,
    severity: "ok",
    summary: "ok",
    details: {},
    ...overrides,
  }
}

describe("namedNeighbors", () => {
  it("lists redirect hops that are not the compiled subject", () => {
    const neighbors = namedNeighbors({
      scanMode: "passive",
      portrait: portrait(),
      checks: [
        check({
          id: "redirect_chain",
          details: {
            chain: [
              { url: "https://nyaack.app/", status: 302, location: "https://app.nyaack.com/" },
              { url: "https://app.nyaack.com/", status: 200 },
            ],
          },
        }),
        check({
          id: "dns_ct_subdomains",
          details: { reason: "ct_skipped_tier", hosts: ["www.nyaack.app"] },
        }),
      ],
    })
    expect(neighbors).toEqual([
      expect.objectContaining({
        source: "redirect",
        compileUrl: "https://app.nyaack.com/",
        label: "app.nyaack.com",
        relation: "other_registrable",
        registrable: "nyaack.com",
      }),
    ])
  })

  it("adds CT hosts on hybrid and skips guest CT", () => {
    const checks: ScanCheckResult[] = [
      check({
        id: "dns_ct_subdomains",
        category: "DNS",
        details: {
          reason: "ct_hosts_sampled",
          hosts: ["nyaack.app", "www.nyaack.app", "mail.nyaack.app"],
        },
      }),
    ]
    expect(namedNeighbors({ scanMode: "passive", portrait: portrait(), checks })).toEqual([])
    const hybrid = namedNeighbors({ scanMode: "hybrid", portrait: portrait(), checks })
    expect(hybrid.map((item) => item.compileUrl)).toEqual([
      "https://www.nyaack.app/",
      "https://mail.nyaack.app/",
    ])
    expect(hybrid[0]?.relation).toBe("same_registrable")
  })

  it("names sitemap URLs only when the check ran", () => {
    const checks: ScanCheckResult[] = [
      check({
        id: "content_sitemap_inventory",
        category: "Content",
        details: {
          reason: "sitemap_inventory_named",
          urls: ["https://nyaack.app/login", "https://nyaack.app/"],
        },
      }),
    ]
    expect(namedNeighbors({ scanMode: "passive", portrait: portrait(), checks })).toEqual([])
    expect(
      namedNeighbors({ scanMode: "hybrid", portrait: portrait(), checks }).map((item) => item.compileUrl)
    ).toEqual(["https://nyaack.app/login"])
    expect(
      namedNeighbors({ scanMode: "hybrid", portrait: portrait(), checks })[0]?.kind
    ).toBe("route")
  })

  it("keeps sitemap documents out of the named routes", () => {
    const neighbors = namedNeighbors({
      scanMode: "hybrid",
      portrait: portrait(),
      checks: [
        check({
          id: "content_sitemap_inventory",
          category: "Content",
          details: {
            reason: "sitemap_inventory_named",
            urls: ["https://nyaack.app/post-sitemap1.xml", "https://nyaack.app/login"],
          },
        }),
      ],
    })
    expect(neighbors.map((item) => item.compileUrl)).toEqual(["https://nyaack.app/login"])
  })

  it("chains redirect hops and stars CT from the compiled center", () => {
    const neighbors = namedNeighbors({
      scanMode: "hybrid",
      portrait: portrait(),
      checks: [
        check({
          id: "redirect_chain",
          details: {
            chain: [
              { url: "https://nyaack.app/", status: 302, location: "https://www.nyaack.app/" },
              { url: "https://www.nyaack.app/", status: 302, location: "https://app.nyaack.com/" },
              { url: "https://app.nyaack.com/", status: 200 },
            ],
          },
        }),
        check({
          id: "dns_ct_subdomains",
          category: "DNS",
          details: { reason: "ct_hosts_sampled", hosts: ["mail.nyaack.app"] },
        }),
      ],
    })
    const graph = constellationGraph({ portrait: portrait(), neighbors })
    expect(graph.edges).toEqual([
      expect.objectContaining({
        kind: "redirect",
        to: "redirect:https://www.nyaack.app/",
      }),
      expect.objectContaining({
        kind: "redirect",
        from: "redirect:https://www.nyaack.app/",
        to: "redirect:https://app.nyaack.com/",
      }),
      expect.objectContaining({
        kind: "ct",
        from: "compiled:https://nyaack.app/",
        to: "ct:https://mail.nyaack.app/",
      }),
    ])
    expect(graph.edges[0]?.from).toBe("compiled:https://nyaack.app/")
  })

  it("lists the CT sample and draws twenty names on the orbit", () => {
    const hosts = Array.from({ length: 24 }, (_, index) => `h${index}.nyaack.app`)
    const neighbors = namedNeighbors({
      scanMode: "hybrid",
      portrait: portrait(),
      checks: [
        check({
          id: "dns_ct_subdomains",
          category: "DNS",
          details: { reason: "ct_hosts_sampled", hosts },
        }),
      ],
    })
    expect(neighbors.filter((item) => item.source === "ct")).toHaveLength(24)
    const graph = constellationGraph({ portrait: portrait(), neighbors: faceNeighbors(neighbors) })
    expect(graph.nodes.filter((node) => node.source === "ct")).toHaveLength(20)
  })

  it("counts named neighbors by source without treating sitemap as face hosts", () => {
    const neighbors = namedNeighbors({
      scanMode: "hybrid",
      portrait: portrait(),
      checks: [
        check({
          id: "redirect_chain",
          details: {
            chain: [
              { url: "https://nyaack.app/", status: 302, location: "https://app.nyaack.com/" },
              { url: "https://app.nyaack.com/", status: 200 },
            ],
          },
        }),
        check({
          id: "dns_ct_subdomains",
          category: "DNS",
          details: { reason: "ct_hosts_sampled", hosts: ["www.nyaack.app", "mail.nyaack.app"] },
        }),
        check({
          id: "content_sitemap_inventory",
          category: "Content",
          details: {
            reason: "sitemap_inventory_named",
            urls: ["https://nyaack.app/post-sitemap1.xml", "https://nyaack.app/login"],
          },
        }),
      ],
    })
    expect(countNamedBySource(neighbors)).toEqual({ redirect: 1, ct: 2, sitemap: 1 })
    expect(countNamedInventory(neighbors)).toEqual({ hosts: 3, routes: 1, otherRegistrable: 1 })
    expect(faceNeighbors(neighbors).map((item) => item.source)).toEqual(["redirect", "ct", "ct"])
    expect(constellationNeighbors(neighbors).map((item) => item.source)).toEqual(["redirect", "sitemap"])
    expect(neighborMatchesQuery(neighbors[3]!, "login")).toBe(true)
  })

  it("draws sitemap routes on the orbit instead of certificate hosts", () => {
    const neighbors = namedNeighbors({
      scanMode: "hybrid",
      portrait: portrait(),
      checks: [
        check({
          id: "dns_ct_subdomains",
          category: "DNS",
          details: { reason: "ct_hosts_sampled", hosts: ["mail.nyaack.app"] },
        }),
        check({
          id: "content_sitemap_inventory",
          category: "Content",
          details: {
            reason: "sitemap_inventory_named",
            urls: ["https://nyaack.app/try", "https://nyaack.app/plans"],
          },
        }),
      ],
    })
    const graph = constellationGraph({
      portrait: portrait(),
      neighbors: constellationNeighbors(neighbors),
    })
    expect(graph.nodes.filter((node) => node.source === "sitemap").map((node) => node.label)).toEqual([
      "nyaack.app/try",
      "nyaack.app/plans",
    ])
    expect(graph.nodes.some((node) => node.source === "ct")).toBe(false)
    expect(graph.edges.filter((edge) => edge.kind === "sitemap")).toHaveLength(2)
  })

  it("keeps a compiled-only graph when CT named no other host", () => {
    const graph = constellationGraph({ portrait: portrait(), neighbors: [] })
    expect(graph.nodes).toEqual([
      expect.objectContaining({ kind: "compiled", label: "nyaack.app" }),
    ])
    expect(graph.edges).toEqual([])
  })
})

describe("ctCoverage", () => {
  it("separates unread, skipped, and apex-only reads", () => {
    expect(ctCoverage([check({ id: "dns_ct_subdomains", status: "failed", details: { reason: "ct_lookup_failed" } })], "hybrid")).toBe("unread")
    expect(ctCoverage([check({ id: "dns_ct_subdomains", details: { reason: "ct_skipped_tier" } })], "passive")).toBe("skipped")
    expect(ctCoverage([check({ id: "dns_ct_subdomains", details: { reason: "ct_hosts_apex_only", hosts: ["nyaack.app"] } })], "hybrid")).toBe("apex_only")
  })
})

describe("constellationNamedPending", () => {
  it("waits while CT or sitemap is still open on hybrid", () => {
    expect(
      constellationNamedPending(
        [
          check({ id: "dns_ct_subdomains", status: "active" }),
          check({ id: "content_sitemap_inventory", status: "done" }),
        ],
        "hybrid"
      )
    ).toBe(true)
    expect(
      constellationNamedPending(
        [
          check({ id: "dns_ct_subdomains", status: "done" }),
          check({ id: "content_sitemap_inventory", status: "pending" }),
        ],
        "hybrid"
      )
    ).toBe(true)
  })

  it("does not wait after those checks close, or in passive", () => {
    expect(
      constellationNamedPending(
        [
          check({ id: "dns_ct_subdomains", status: "done" }),
          check({ id: "content_sitemap_inventory", status: "failed" }),
        ],
        "hybrid"
      )
    ).toBe(false)
    expect(
      constellationNamedPending(
        [check({ id: "dns_ct_subdomains", status: "pending" })],
        "passive"
      )
    ).toBe(false)
  })
})

