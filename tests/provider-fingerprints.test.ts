import { describe, expect, it } from "vitest"

import { detectDnsProvider } from "../src/checks/dns"
import { detectHostingProvider } from "../src/checks/hosting"

describe("provider fingerprints", () => {
  it("classifies Bunny nameservers instead of Unknown", () => {
    expect(detectDnsProvider(["kiki.bunny.net", "coco.bunny.net"])).toBe("Bunny DNS")
    expect(detectDnsProvider(["ns1.bunny.net"])).toBe("Bunny DNS")
  })

  it("keeps existing DNS provider matches", () => {
    expect(detectDnsProvider(["elsa.ns.cloudflare.com", "fred.ns.cloudflare.com"])).toBe("Cloudflare")
    expect(detectDnsProvider(["ns-123.awsdns-45.org"])).toBe("AWS Route53")
  })

  it("classifies Bunny CDN hosting from CNAME, reverse DNS, and server header", () => {
    expect(detectHostingProvider(["pullzone.b-cdn.net"])).toBe("Bunny")
    expect(detectHostingProvider(["cdn.bunny.net"])).toBe("Bunny")
    expect(detectHostingProvider(["BunnyCDN"])).toBe("Bunny")
  })

  it("keeps existing hosting provider matches", () => {
    expect(detectHostingProvider(["ec2.amazonaws.com"])).toBe("AWS")
    expect(detectHostingProvider(["something.cloudflare.com"])).toBe("Cloudflare")
    expect(detectHostingProvider(["Vercel, Inc"])).toBe("Vercel")
  })
})
