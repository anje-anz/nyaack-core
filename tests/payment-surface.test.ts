import { describe, expect, it } from "vitest"

import { evidenceLayerForCheck } from "../src/evidence-layers"
import { assessPaymentSurface } from "../src/payment-surface"
import type { ScanCheckResult } from "../src/types"

describe("assessPaymentSurface", () => {
  it("ignores the word Stripe when the document does not load it", () => {
    const html = "<p>Stripe is mentioned twelve times in these terms. Stripe Stripe.</p>"
    expect(assessPaymentSurface(html, "nyaack.app").reason).toBe("payment_surface_absent")
  })

  it("names Stripe from a script on the document already in hand", () => {
    const html = '<script src="https://js.stripe.com/v3"></script>'
    const reading = assessPaymentSurface(html, "shop.example")
    expect(reading.reason).toBe("payment_psp_present")
    expect(reading.providers).toEqual(["Stripe"])
    expect(reading.hosts).toEqual(["js.stripe.com"])
  })

  it("does not treat a relative checkout path as a processor", () => {
    const html = '<form action="/checkout"><script src="/app.js"></script></form>'
    expect(assessPaymentSurface(html, "shop.example").reason).toBe("payment_surface_absent")
  })

  it("treats a known checkout landing host as a fact", () => {
    const reading = assessPaymentSurface("<html></html>", "checkout.stripe.com")
    expect(reading.reason).toBe("payment_checkout_host")
    expect(reading.providers).toEqual(["Stripe"])
    expect(reading.checkoutLanding).toBe(true)
  })

  it("keeps an unknown third-party checkout host as a hypothesis", () => {
    const html = '<iframe src="https://checkout.unknown-pay.test/pay"></iframe>'
    const reading = assessPaymentSurface(html, "shop.example")
    expect(reading.reason).toBe("payment_checkout_ambiguous")
    expect(reading.ambiguousHosts).toEqual(["checkout.unknown-pay.test"])
    const check = {
      id: "security_payment_surface",
      details: { reason: reading.reason },
    } as ScanCheckResult
    expect(evidenceLayerForCheck(check)).toBe("hypothesis")
  })

  it("does not call the site's own checkout host a third-party processor", () => {
    const html = '<form action="https://checkout.shop.example/pay"></form>'
    expect(assessPaymentSurface(html, "shop.example").reason).toBe("payment_surface_absent")
  })
})
