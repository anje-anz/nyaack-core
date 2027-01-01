import { describe, expect, it } from "vitest"

import { expandSpfLookups } from "../src/checks/email-dns"
import { assessMixedContent, assessNamedHeader } from "../src/checks/document-quality"
import { missingCookieFlags, readSetCookies } from "../src/checks/security"
import { assessTlsSession } from "../src/checks/ssl"

describe("giro 18 methods", () => {
  it("reads cookie flags after the first semicolon, one cookie at a time", () => {
    const headers = new Headers()
    headers.append("set-cookie", "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
    headers.append("set-cookie", "theme=dark; Path=/")
    const cookies = readSetCookies(headers)
    expect(cookies).toHaveLength(2)
    expect(missingCookieFlags(cookies).sort()).toEqual(["HttpOnly", "SameSite", "Secure"])
    expect(missingCookieFlags(["sid=SecureHttpOnlySameSite; Path=/"]).sort()).toEqual([
      "HttpOnly",
      "SameSite",
      "Secure",
    ])
  })

  it("expands SPF includes until the RFC 7208 cap and marks unread lookups", async () => {
    const records: Record<string, string[]> = {
      "shop.example": ["v=spf1 include:a.example include:b.example ~all"],
      "a.example": ["v=spf1 include:c.example include:d.example include:e.example include:f.example include:g.example ~all"],
      "b.example": ["v=spf1 include:h.example include:i.example include:j.example include:k.example ~all"],
      "c.example": ["v=spf1 ~all"],
      "d.example": ["v=spf1 ~all"],
      "e.example": ["v=spf1 ~all"],
      "f.example": ["v=spf1 ~all"],
      "g.example": ["v=spf1 ~all"],
      "h.example": ["v=spf1 ~all"],
      "i.example": ["v=spf1 ~all"],
      "j.example": ["v=spf1 ~all"],
      "k.example": ["v=spf1 ~all"],
    }
    const expanded = await expandSpfLookups("shop.example", async (name) => {
      const found = records[name]
      if (!found) throw new Error("missing")
      return found
    })
    expect(expanded.overLimit).toBe(true)
    expect(expanded.lookups).toBeGreaterThan(10)

    const unread = await expandSpfLookups("shop.example", async (name) => {
      if (name === "shop.example") return ["v=spf1 include:missing.example ~all"]
      throw new Error("dns")
    })
    expect(unread.unread).toBe(true)
  })

  it("grades the negotiated TLS session without calling an OCSP responder", () => {
    expect(assessTlsSession({ protocol: "TLSv1.3", cipher: "TLS_AES_256_GCM_SHA384" }).reason).toBe("tls_session_ok")
    expect(assessTlsSession({ protocol: "TLSv1", cipher: "AES128-SHA" }).reason).toBe("tls_session_weak")
    expect(assessTlsSession({ protocol: "TLSv1.2", cipher: "ECDHE-RSA-RC4-SHA" }).reason).toBe("tls_session_weak")
  })

  it("flags mixed content on script img and iframe src", () => {
    expect(assessMixedContent(`<img src="https://cdn.example/a.png">`).reason).toBe("mixed_content_absent")
    expect(assessMixedContent(`<script src="http://cdn.example/a.js"></script>`).reason).toBe("mixed_content_present")
    expect(assessNamedHeader(null, "coop_present", "coop_absent", "COOP").reason).toBe("coop_absent")
  })
})
