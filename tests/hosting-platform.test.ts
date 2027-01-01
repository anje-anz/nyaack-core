import { describe, expect, it } from "vitest"

import { detectManagedPlatform } from "../src/checks/hosting"
import { buildOriginPortrait } from "../src/portrait"
import type { ScanCheckResult } from "../src/types"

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

describe("detectManagedPlatform", () => {
  it("does not treat generic wp-content as WordPress.com", () => {
    const match = detectManagedPlatform(
      [],
      [],
      "nginx",
      "",
      `<html><link href="/wp-content/themes/theme/style.css"><a href="https://wordpress.com">hosted</a></html>`
    )
    expect(match.platform).toBe("Unknown")
    expect(match.architecture).toBe("wordpress")
  })

  it("names WordPress.com from CNAME or generator, not from HTML links", () => {
    const fromCname = detectManagedPlatform([], ["example.wordpress.com"], "", "", "<html></html>")
    expect(fromCname.platform).toBe("WordPress.com")
    const fromGenerator = detectManagedPlatform(
      [],
      [],
      "",
      "",
      `<meta name="generator" content="WordPress.com">`
    )
    expect(fromGenerator.platform).toBe("WordPress.com")
  })

  it("still detects Shopify from CDN urls in the page", () => {
    const match = detectManagedPlatform([], [], "", "", `<script src="https://cdn.shopify.com/s/files/x.js"></script>`)
    expect(match.platform).toBe("Shopify")
  })
})

describe("buildOriginPortrait for self-hosted WordPress", () => {
  it("treats unknown platform + wordpress architecture as custom_origin", () => {
    const portrait = buildOriginPortrait({
      hostname: "css-tricks.com",
      targetUrl: "https://css-tricks.com/",
      checks: [
        check({
          id: "hosting_platform",
          details: {
            platform: "Unknown",
            platformConfidence: 0,
            architecture: "wordpress",
            serverHeader: "nginx",
            contentType: "text/html",
          },
        }),
        check({ id: "status_code", details: { reason: "http_status_ok", status: 200 } }),
        check({ id: "content_hash", details: { contentLength: 12_000 } }),
      ],
    })
    expect(portrait.kind).toBe("custom_origin")
    expect(portrait.silhouette).toBe("wordpress")
  })
})
