import { describe, expect, it } from "vitest"

import {
  extractShareImageUrl,
  safeShareImageUrl,
  shareImageUrlFromChecks,
} from "../src/share-image"

describe("share image", () => {
  it("reads og:image and resolves a relative URL against the read page", () => {
    const html = `<html><head><meta property="og:image" content="/card.png"></head></html>`
    expect(extractShareImageUrl(html, "https://shop.example/cart")).toBe("https://shop.example/card.png")
  })

  it("prefers og:image over twitter:image", () => {
    const html = `
      <html><head>
        <meta name="twitter:image" content="https://cdn.example/tw.png">
        <meta property="og:image" content="https://cdn.example/og.png">
      </head></html>
    `
    expect(extractShareImageUrl(html, "https://shop.example/")).toBe("https://cdn.example/og.png")
  })

  it("falls back to twitter:image", () => {
    const html = `<html><head><meta name="twitter:image:src" content="https://cdn.example/tw.png"></head></html>`
    expect(extractShareImageUrl(html, "https://shop.example/")).toBe("https://cdn.example/tw.png")
  })

  it("rejects non-http URLs and credentials", () => {
    expect(safeShareImageUrl("javascript:alert(1)", "https://shop.example/")).toBeNull()
    expect(safeShareImageUrl("data:image/png;base64,aaaa", "https://shop.example/")).toBeNull()
    expect(safeShareImageUrl("https://user:pass@cdn.example/og.png")).toBeNull()
  })

  it("returns null when the page declares no share image", () => {
    expect(extractShareImageUrl("<html><head><title>Example</title></head></html>", "https://example.com/")).toBeNull()
  })

  it("reads a persisted content_hash URL", () => {
    expect(
      shareImageUrlFromChecks([
        { id: "content_hash", details: { shareImageUrl: "https://cdn.example/og.png" } },
      ]),
    ).toBe("https://cdn.example/og.png")
  })
})
