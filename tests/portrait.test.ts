import { describe, expect, it } from "vitest"

import { buildOriginPortrait, hasSpaArchitectureHint, isSpaOrAppCoverage } from "../src/portrait"
import { scanResultToMarkdown } from "../src/report-markdown"
import { isBlockedHostname, validateAndNormalizeScanTarget } from "../src/security"
import type { ScanCheckResult } from "../src/types"
import { isPagePath, normalizeTargetUrl, targetPathname } from "../src/validation"

function check(overrides: Partial<ScanCheckResult> & { id: string }): ScanCheckResult {
  return {
    category: "Hosting",
    name: overrides.id,
    priority: "medium",
    status: "done",
    issueCount: 0,
    severity: "ok",
    summary: "ok",
    details: {},
    ...overrides,
  }
}

describe("normalizeTargetUrl", () => {
  it("keeps pathname, strips query and hash", () => {
    expect(normalizeTargetUrl("https://example.com/login?utm=1#x")).toBe("https://example.com/login")
    expect(targetPathname("https://example.com/login")).toBe("/login")
    expect(isPagePath("https://example.com/login")).toBe(true)
  })

  it("defaults host-only input to https origin", () => {
    expect(normalizeTargetUrl("Example.COM")).toBe("https://example.com/")
    expect(isPagePath("https://example.com/")).toBe(false)
  })

  it("refuses private and local targets", async () => {
    expect(isBlockedHostname("127.0.0.1")).toBe(true)
    expect(isBlockedHostname("10.0.0.4")).toBe(true)
    expect(isBlockedHostname("printer.local")).toBe(true)
    await expect(validateAndNormalizeScanTarget("http://127.0.0.1/")).rejects.toMatchObject({ code: "target_not_allowed" })
    await expect(validateAndNormalizeScanTarget("http://foo.local/admin")).rejects.toMatchObject({ code: "target_not_allowed" })
  })
})

describe("buildOriginPortrait", () => {
  it("extracts hostname when the input is a full page URL", () => {
    const portrait = buildOriginPortrait({
      hostname: "https://nyaack.app/dashboard",
      targetUrl: "https://nyaack.app/dashboard",
      checks: [check({ id: "status_code", details: { reason: "http_status_ok", status: 200 } })],
    })
    expect(portrait.hostname).toBe("nyaack.app")
    expect(portrait.subject).toBe("page")
  })

  it("names a managed builder as managed_site", () => {
    const portrait = buildOriginPortrait({
      hostname: "shop.example",
      targetUrl: "https://shop.example/",
      checks: [
        check({
          id: "hosting_platform",
          details: { platform: "Wix", platformConfidence: 0.84, architecture: "static-or-unknown" },
        }),
        check({ id: "status_code", details: { reason: "http_status_ok", status: 200 } }),
        check({ id: "hosting_ip", details: { ip: "1.2.3.4" } }),
      ],
    })
    expect(portrait.kind).toBe("managed_site")
    expect(portrait.reason).toBe("portrait_managed_site")
    expect(portrait.silhouette).toBe("Wix")
    expect(portrait.occlusion).toBe("none")
  })

  it("treats unknown platform with HTTP as custom_origin", () => {
    const portrait = buildOriginPortrait({
      hostname: "vps.example",
      targetUrl: "https://vps.example/",
      checks: [
        check({
          id: "hosting_platform",
          details: {
            platform: "Unknown",
            platformConfidence: 0,
            architecture: "static-or-unknown",
            serverHeader: "nginx",
            contentType: "text/html",
          },
        }),
        check({ id: "status_code", details: { reason: "http_status_ok", status: 200 } }),
        check({ id: "hosting_ip", details: { ip: "203.0.113.9" } }),
        check({ id: "content_hash", details: { contentLength: 4200 } }),
      ],
    })
    expect(portrait.kind).toBe("custom_origin")
    expect(portrait.silhouette).toBe("nginx")
    expect(portrait.evidence.some((item) => item.kind === "server")).toBe(true)
  })

  it("marks bot wall as occluded", () => {
    const portrait = buildOriginPortrait({
      hostname: "walled.example",
      targetUrl: "https://walled.example/",
      checks: [
        check({
          id: "status_code",
          details: { reason: "bot_wall_unresolved", botWall: "cloudflare" },
        }),
      ],
    })
    expect(portrait.kind).toBe("occluded")
    expect(portrait.occlusion).toBe("bot_wall")
  })

  it("keeps occluded kind when a bot wall sits in front of an app stack", () => {
    const portrait = buildOriginPortrait({
      hostname: "nyaack.app",
      targetUrl: "https://nyaack.app/",
      checks: [
        check({
          id: "hosting_platform",
          details: { platform: "Vercel", architecture: "nextjs", platformConfidence: 0.9 },
        }),
        check({
          id: "status_code",
          details: { reason: "bot_wall_unresolved", botWall: "vercel" },
        }),
      ],
    })
    expect(portrait.kind).toBe("occluded")
    expect(isSpaOrAppCoverage(portrait)).toBe(false)
    expect(hasSpaArchitectureHint(portrait)).toBe(true)
  })

  it("marks JSON-only responses as api_like", () => {
    const portrait = buildOriginPortrait({
      hostname: "api.example",
      targetUrl: "https://api.example/v1/health",
      checks: [
        check({
          id: "hosting_platform",
          details: {
            platform: "Unknown",
            contentType: "application/json",
            architecture: "static-or-unknown",
          },
        }),
        check({ id: "status_code", details: { reason: "http_status_ok", status: 200 } }),
        check({ id: "content_hash", details: { contentLength: 80 } }),
      ],
    })
    expect(portrait.kind).toBe("api_like")
    expect(portrait.subject).toBe("page")
    expect(portrait.pathname).toBe("/v1/health")
  })

  it("names nextjs without a builder as spa_or_app", () => {
    const portrait = buildOriginPortrait({
      hostname: "app.example",
      targetUrl: "https://app.example/",
      checks: [
        check({
          id: "hosting_platform",
          details: { platform: "Unknown", architecture: "nextjs", platformConfidence: 0 },
        }),
        check({ id: "status_code", details: { reason: "http_status_ok", status: 200 } }),
        check({ id: "content_hash", details: { contentLength: 12_000 } }),
      ],
    })
    expect(portrait.kind).toBe("spa_or_app")
    expect(portrait.silhouette).toBe("nextjs")
  })

  it("treats nextjs architecture as SPA coverage even when the kind is managed_site", () => {
    const portrait = buildOriginPortrait({
      hostname: "nyaack.app",
      targetUrl: "https://nyaack.app/",
      checks: [
        check({
          id: "hosting_platform",
          details: { platform: "Vercel", architecture: "nextjs", platformConfidence: 0.9 },
        }),
        check({ id: "status_code", details: { reason: "http_status_ok", status: 200 } }),
        check({ id: "content_hash", details: { contentLength: 12_000 } }),
      ],
    })
    expect(portrait.kind).toBe("managed_site")
    expect(isSpaOrAppCoverage(portrait)).toBe(true)
  })

  it("names DNS-ok HTTP-dead origins as not_web", () => {
    const portrait = buildOriginPortrait({
      hostname: "iot.example",
      targetUrl: "https://iot.example/",
      checks: [
        check({ id: "hosting_ip", details: { ip: "203.0.113.8" }, status: "done" }),
        check({ id: "status_code", status: "failed", details: { reason: "http_status_unreachable" } }),
      ],
      domainInfo: {
        registrar: "Unknown",
        expires: "Unknown",
        ip: "203.0.113.8",
        ssl: "Invalid",
        platform: "Unknown",
        platformConfidence: 0,
        managedLikelihood: "unknown",
        managedSignals: [],
        hostingProvider: "Unknown",
        dnsProvider: "Unknown",
        architecture: "static-or-unknown",
        serverSignature: "N/A",
        adProviders: [],
      },
    })
    expect(portrait.kind).toBe("not_web")
    expect(portrait.occlusion).toBe("no_http")
  })

  it("exports portrait before actions in markdown", () => {
    const portrait = buildOriginPortrait({
      hostname: "shop.example",
      targetUrl: "https://shop.example/",
      checks: [
        check({
          id: "hosting_platform",
          details: { platform: "Wix", platformConfidence: 0.84, architecture: "static-or-unknown" },
        }),
        check({ id: "status_code", details: { reason: "http_status_ok" } }),
      ],
    })
    const markdown = scanResultToMarkdown({
      domain: "shop.example",
      checks: [],
      portrait,
      securityRecommendations: ["Watch the origin."],
    })
    expect(markdown.indexOf("## Portrait")).toBeGreaterThan(-1)
    expect(markdown.indexOf("## Portrait")).toBeLessThan(markdown.indexOf("## Actions"))
    expect(markdown).toContain("Kind: managed_site (portrait_managed_site)")
    expect(markdown).toContain("Compiled: https://shop.example/ (DNS/TLS of shop.example)")
  })
})
