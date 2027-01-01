export type PaymentProviderId =
  | "stripe"
  | "paypal"
  | "adyen"
  | "square"
  | "braintree"
  | "klarna"
  | "shopify"

export type PaymentSurfaceReason =
  | "payment_psp_present"
  | "payment_checkout_host"
  | "payment_surface_absent"
  | "payment_checkout_ambiguous"

type CatalogHost = {
  provider: PaymentProviderId
  host: string
  checkoutLanding: boolean
}

const CATALOG: CatalogHost[] = [
  { provider: "stripe", host: "js.stripe.com", checkoutLanding: false },
  { provider: "stripe", host: "m.stripe.network", checkoutLanding: false },
  { provider: "stripe", host: "hooks.stripe.com", checkoutLanding: false },
  { provider: "stripe", host: "q.stripe.com", checkoutLanding: false },
  { provider: "stripe", host: "checkout.stripe.com", checkoutLanding: true },
  { provider: "stripe", host: "buy.stripe.com", checkoutLanding: true },
  { provider: "paypal", host: "paypal.com", checkoutLanding: false },
  { provider: "paypal", host: "paypalobjects.com", checkoutLanding: false },
  { provider: "paypal", host: "checkout.paypal.com", checkoutLanding: true },
  { provider: "adyen", host: "checkoutshopper-live.adyen.com", checkoutLanding: true },
  { provider: "adyen", host: "checkoutshopper-test.adyen.com", checkoutLanding: true },
  { provider: "square", host: "js.squareup.com", checkoutLanding: false },
  { provider: "square", host: "web.squarecdn.com", checkoutLanding: false },
  { provider: "square", host: "pci-connect.squareup.com", checkoutLanding: false },
  { provider: "braintree", host: "js.braintreegateway.com", checkoutLanding: false },
  { provider: "braintree", host: "assets.braintreegateway.com", checkoutLanding: false },
  { provider: "klarna", host: "js.klarna.com", checkoutLanding: false },
  { provider: "klarna", host: "x.klarnacdn.net", checkoutLanding: false },
  { provider: "shopify", host: "checkout.shopify.com", checkoutLanding: true },
]

const PROVIDER_LABEL: Record<PaymentProviderId, string> = {
  stripe: "Stripe",
  paypal: "PayPal",
  adyen: "Adyen",
  square: "Square",
  braintree: "Braintree",
  klarna: "Klarna",
  shopify: "Shopify",
}

const CHECKOUT_LABEL = /^(checkout|payments?|billing)$/

export type PaymentSurfaceReading = {
  reason: PaymentSurfaceReason
  providers: string[]
  hosts: string[]
  ambiguousHosts: string[]
  checkoutLanding: boolean
}

function hostMatches(host: string, pattern: string): boolean {
  return host === pattern || host.endsWith(`.${pattern}`)
}

function catalogHit(host: string): CatalogHost | null {
  return CATALOG.find((entry) => hostMatches(host, entry.host)) ?? null
}

function sameSite(documentHost: string, host: string): boolean {
  return host === documentHost || host.endsWith(`.${documentHost}`)
}

function looksLikeCheckoutHost(host: string): boolean {
  return host.split(".").some((label) => CHECKOUT_LABEL.test(label))
}

function hostFromEmbed(value: string): string | null {
  const trimmed = value.trim()
  if (!trimmed || trimmed.startsWith("#") || /^javascript:/i.test(trimmed) || /^data:/i.test(trimmed) || /^mailto:/i.test(trimmed)) {
    return null
  }
  const withProtocol = trimmed.startsWith("//") ? `https:${trimmed}` : trimmed
  if (!/^https?:\/\//i.test(withProtocol)) return null
  try {
    return new URL(withProtocol).hostname.toLowerCase()
  } catch {
    return null
  }
}

function attrValues(html: string, tagName: string, attrName: string): string[] {
  const regex = new RegExp(`<${tagName}\\b[^>]*\\s${attrName}=["']([^"']+)["'][^>]*>`, "gi")
  const values: string[] = []
  let match = regex.exec(html)
  while (match) {
    values.push(match[1])
    match = regex.exec(html)
  }
  return values
}

export function assessPaymentSurface(html: string, documentHost: string): PaymentSurfaceReading {
  const embedHosts = [
    ...attrValues(html, "script", "src"),
    ...attrValues(html, "iframe", "src"),
    ...attrValues(html, "form", "action"),
  ]
    .map(hostFromEmbed)
    .filter((host): host is string => Boolean(host))

  const providers = new Set<string>()
  const hosts = new Set<string>()
  const ambiguous = new Set<string>()
  let checkoutLanding = false

  const landing = catalogHit(documentHost)
  if (landing?.checkoutLanding) {
    checkoutLanding = true
    providers.add(PROVIDER_LABEL[landing.provider])
    hosts.add(documentHost)
  }

  for (const host of embedHosts) {
    const known = catalogHit(host)
    if (known) {
      providers.add(PROVIDER_LABEL[known.provider])
      hosts.add(host)
      continue
    }
    if (!sameSite(documentHost, host) && looksLikeCheckoutHost(host)) {
      ambiguous.add(host)
    }
  }

  if (providers.size > 0) {
    return {
      reason: checkoutLanding && embedHosts.every((host) => !catalogHit(host))
        ? "payment_checkout_host"
        : "payment_psp_present",
      providers: [...providers],
      hosts: [...hosts],
      ambiguousHosts: [...ambiguous],
      checkoutLanding,
    }
  }

  if (ambiguous.size > 0) {
    return {
      reason: "payment_checkout_ambiguous",
      providers: [],
      hosts: [],
      ambiguousHosts: [...ambiguous],
      checkoutLanding: false,
    }
  }

  return {
    reason: "payment_surface_absent",
    providers: [],
    hosts: [],
    ambiguousHosts: [],
    checkoutLanding: false,
  }
}
