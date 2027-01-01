import { describe, expect, it } from "vitest"

import {
  isSitemapIndexXml,
  parseRobotsSitemapUrls,
  parseSitemapLocs,
} from "../src/checks/sitemap"
import { isSitemapDocumentUrl } from "../src/sitemap-url"
import { registrableRelation } from "../src/validation"

describe("sitemap inventory parsers", () => {
  it("reads Sitemap lines from robots.txt", () => {
    expect(
      parseRobotsSitemapUrls("User-agent: *\nDisallow: /tmp\nSitemap: https://nyaack.app/sitemap.xml\n")
    ).toEqual(["https://nyaack.app/sitemap.xml"])
  })

  it("extracts loc entries and detects indexes", () => {
    const index = `<?xml version="1.0"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>https://nyaack.app/sitemap-pages.xml</loc></sitemap></sitemapindex>`
    expect(isSitemapIndexXml(index)).toBe(true)
    expect(parseSitemapLocs(index)).toEqual(["https://nyaack.app/sitemap-pages.xml"])
    expect(isSitemapDocumentUrl("https://nyaack.app/sitemap-pages.xml")).toBe(true)
    expect(isSitemapDocumentUrl("https://nyaack.app/blog/hello")).toBe(false)
  })
})

describe("registrableRelation", () => {
  it("keeps nyaack.app and app.nyaack.com as other registrable domains", () => {
    expect(registrableRelation("nyaack.app", "app.nyaack.com")).toBe("other_registrable")
    expect(registrableRelation("nyaack.app", "www.nyaack.app")).toBe("same_registrable")
  })
})
