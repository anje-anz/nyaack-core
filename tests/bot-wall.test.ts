import { describe, expect, it } from "vitest"

import { applyBotWallSkip, detectBotWall } from "../src/bot-wall"
import { classifyCheckOutcome } from "../src/check-presentation"
import { compareUaScans, type UaScanResult } from "../src/checks/redirect"
import type { ScanCheckResult } from "../src/types"

function makeCheck(overrides: Partial<ScanCheckResult>): ScanCheckResult {
  return {
    id: "security_embed_inventory",
    category: "Security",
    name: "embed",
    priority: "medium",
    status: "pending",
    issueCount: 0,
    severity: "ok",
    summary: "",
    details: {},
    ...overrides,
  }
}

function makeUaScan(overrides: Partial<UaScanResult>): UaScanResult {
  return {
    id: "browser",
    finalUrl: "https://example.com/",
    finalHostname: "example.com",
    finalStatus: 200,
    chainLength: 1,
    title: "Example",
    contentHash: "hash-a",
    botWall: false,
    botWallKind: null,
    ...overrides,
  }
}

describe("bot wall detection", () => {
  it("detects Vercel challenge headers and interstitial copy", () => {
    const headers = new Headers({ "x-vercel-mitigated": "challenge" })
    expect(detectBotWall({ status: 403, headers }).kind).toBe("vercel_challenge")
    expect(
      detectBotWall({
        status: 403,
        html: "<title>We're verifying your browser</title><p>Vercel Security Checkpoint</p>",
        title: "We're verifying your browser",
      }).kind
    ).toBe("vercel_challenge")
  })

  it("detects Cloudflare challenge platform", () => {
    const headers = new Headers({ "cf-mitigated": "challenge" })
    expect(detectBotWall({ status: 403, headers }).kind).toBe("cloudflare_challenge")
  })

  it("detects the Cloudflare interstitial in any language", () => {
    const html = `<title>Un momento...</title><script>window._cf_chl_opt = {cType: 'managed'};
      a.src = '/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1?ray=1';</script>`
    expect(detectBotWall({ status: 403, html, title: "Un momento..." }).kind).toBe("cloudflare_challenge")
  })

  it("does not take the script Cloudflare adds to normal pages for a wall", () => {
    const html = `<title>Laravel</title><h1>The PHP framework</h1>
      <script>window.__CF$cv$params={r:'1'};a.src='/cdn-cgi/challenge-platform/scripts/jsd/main.js';</script>
      <script src="/cdn-cgi/challenge-platform/h/b/scripts/jsd/abc/main.js"></script>`
    expect(detectBotWall({ status: 200, html, title: "Laravel" }).detected).toBe(false)
  })

  it("does not flag a normal HTML homepage", () => {
    const detected = detectBotWall({
      status: 200,
      html: "<html><title>Docs</title><script src='/_next/static/chunk.js'></script></html>",
      title: "Docs",
    })
    expect(detected.detected).toBe(false)
    expect(detected.resolved).toBe(true)
  })

  it("skips HTML checks as informational, not risk", () => {
    const item = applyBotWallSkip(
      makeCheck({}),
      { detected: true, kind: "vercel_challenge", resolved: false },
      "html"
    )
    expect(item.severity).toBe("ok")
    expect(item.issueCount).toBe(0)
    expect(item.details?.reason).toBe("html_blocked_by_bot_wall")
    expect(classifyCheckOutcome(item)).toBe("skipped")
  })

  it("does not treat UA divergence behind a challenge as cloaking", () => {
    const browser = makeUaScan({
      botWall: true,
      botWallKind: "vercel_challenge",
      title: "We're verifying your browser",
      contentHash: "challenge",
      finalStatus: 403,
    })
    const bot = makeUaScan({
      id: "googlebot",
      botWall: true,
      botWallKind: "vercel_challenge",
      title: "Just a moment...",
      contentHash: "other-challenge",
      finalStatus: 403,
    })
    const compared = compareUaScans("example.com", browser, [bot])
    expect(compared.details.reason).toBe("ua_bot_wall")
    expect(compared.issueCount).toBe(0)
    expect(compared.severity).toBe("ok")
  })
})
