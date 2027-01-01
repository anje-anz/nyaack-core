import { lookup, resolveCname, reverse } from "../dns"

import type { ScanCheckResult, ScanRuntimeContext } from "../types"
import { createCheckList } from "./progress"
import { normalizeDomain, pageUrl } from "./utils"
import { ensureCachedHomepage } from "../http-cache"
import { compilerUserAgent } from "../compiler-ua"
import { timeLimit } from "../scan-scope"
import { once } from "../once"
import { services } from "../services"

const SUSPICIOUS_ASN_KEYWORDS = [
  "bulletproof",
  "offshore",
  "anonymous",
]

export function detectHostingProvider(signals: string[]): string {
  const joined = signals.join(" ").toLowerCase()
  if (joined.includes("framer")) return "Framer"
  if (joined.includes("vercel")) return "Vercel"
  if (joined.includes("netlify")) return "Netlify"
  if (joined.includes("hetzner")) return "Hetzner"
  if (joined.includes("fastly")) return "Fastly"
  if (joined.includes("github")) return "GitHub"
  if (joined.includes("cloudflare")) return "Cloudflare"
  if (joined.includes("amazonaws") || joined.includes("amazon.com")) return "AWS"
  if (joined.includes("googleusercontent")) return "Google Cloud"
  if (joined.includes("digitalocean")) return "DigitalOcean"
  if (joined.includes("ovh")) return "OVH"
  if (joined.includes("b-cdn") || joined.includes("bunnycdn") || joined.includes("bunny.net")) return "Bunny"
  return "Unknown"
}

/** A known name when we have one. Otherwise the organization string the IP lookup returned. */
export function providerName(signals: string[], org = ""): string {
  const known = detectHostingProvider([...signals, org])
  if (known !== "Unknown") return known
  const clean = org.trim()
  if (!clean || clean === "N/A" || clean.toLowerCase() === "unknown") return "Unknown"
  return clean
}

type IpRecord = {
  success?: boolean
  country?: string
  city?: string
  connection?: { asn?: number | string; isp?: string; org?: string }
}

function readIpRecord(ctx: ScanRuntimeContext, ip: string): Promise<IpRecord> {
  return once(ctx, `ipwho:${ip}`, async () => {
    const response = await fetch(`https://ipwho.is/${ip}`, {
      headers: { accept: "application/json", "user-agent": compilerUserAgent() },
      signal: timeLimit(8_000),
    })
    if (!response.ok) throw new Error("Geo API not reachable")
    const data = (await response.json()) as IpRecord
    if (!data.success) throw new Error("Geo lookup failed")
    return data
  })
}

async function organizationOfIp(ctx: ScanRuntimeContext, ip: string): Promise<string> {
  if (!services().ipWhois) return ""
  const data = await readIpRecord(ctx, ip)
  return String(data.connection?.org ?? data.connection?.isp ?? "")
}

type PlatformMatch = {
  platform: string
  confidence: number
  managedLikelihood: "high" | "medium" | "low"
  architecture: string
  signals: string[]
}

function extractMetaGenerator(html: string): string {
  const match = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i)
  return match?.[1]?.trim() ?? ""
}

function detectArchitectureFromHtml(html: string): string {
  const lower = html.toLowerCase()
  if (lower.includes("flutter.js") || lower.includes("main.dart.js")) return "flutter-web"
  if (lower.includes("/_framer/") || lower.includes("framerusercontent")) return "framer-runtime"
  if (lower.includes("webflow.js") || lower.includes("w-mod-")) return "webflow-runtime"
  if (lower.includes("__next_f") || lower.includes("__next_data__")) return "nextjs"
  if (lower.includes("/_next/") || lower.includes("__next_data__")) return "nextjs"
  if (lower.includes("window.__nuxt")) return "nuxt"
  if (lower.includes("window.__sveltekit")) return "sveltekit"
  if (lower.includes("data-reactroot") || lower.includes("id=\"__next\"")) return "react-spa"
  if (lower.includes("wp-content") || lower.includes("wp-includes")) return "wordpress"
  return "static-or-unknown"
}

type PlatformCandidate = {
  name: string
  patterns: string[]
  baseScore: number
  html?: boolean
}

export function detectManagedPlatform(
  reverseRecords: string[],
  cnameRecords: string[],
  serverHeader: string,
  poweredByHeader: string,
  html: string
): PlatformMatch {
  const generator = extractMetaGenerator(html)
  const originHaystack =
    `${reverseRecords.join(" ")} ${cnameRecords.join(" ")} ${serverHeader} ${poweredByHeader} ${generator}`.toLowerCase()
  const htmlHaystack = html.toLowerCase()
  const candidates: PlatformCandidate[] = [
    { name: "Framer", patterns: ["framer.website", "framerusercontent"], baseScore: 0.75 },
    { name: "Webflow", patterns: ["webflow.js", "website-files.com", "webflow.io"], baseScore: 0.72 },
    { name: "Wix", patterns: ["wixstatic.com", "wixsite.com", "parastorage.com"], baseScore: 0.72 },
    { name: "Squarespace", patterns: ["squarespace", "sqspcdn", "squarespace-cdn"], baseScore: 0.72 },
    { name: "Shopify", patterns: ["myshopify.com", "cdn.shopify.com", "shopify.com"], baseScore: 0.74 },
    {
      name: "WordPress.com",
      patterns: ["wordpress.com", ".wp.com"],
      baseScore: 0.8,
      html: false,
    },
    { name: "Ghost", patterns: ["ghost.io"], baseScore: 0.64 },
    { name: "Bubble", patterns: ["bubble.io"], baseScore: 0.64 },
    { name: "Carrd", patterns: ["carrd.co"], baseScore: 0.64 },
    { name: "FlutterFlow", patterns: ["flutterflow"], baseScore: 0.74 },
  ]

  const matchedSignals: string[] = []
  let bestPlatform = "Unknown"
  let bestScore = 0
  for (const candidate of candidates) {
    const haystack = candidate.html === false ? originHaystack : `${originHaystack} ${htmlHaystack}`
    const hitPatterns = candidate.patterns.filter((pattern) => haystack.includes(pattern))
    if (hitPatterns.length === 0) continue
    const score = Math.min(0.98, candidate.baseScore + hitPatterns.length * 0.06)
    if (score > bestScore) {
      bestScore = score
      bestPlatform = candidate.name
      matchedSignals.length = 0
      matchedSignals.push(...hitPatterns.map((pattern) => `pattern:${pattern}`))
      if (generator) matchedSignals.push(`meta-generator:${generator}`)
    }
  }

  const managedLikelihood: PlatformMatch["managedLikelihood"] =
    bestScore >= 0.82 ? "high" : bestScore >= 0.65 ? "medium" : "low"
  return {
    platform: bestPlatform,
    confidence: bestScore,
    managedLikelihood,
    architecture: detectArchitectureFromHtml(html),
    signals: matchedSignals,
  }
}

export async function runHostingChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const results = createCheckList(ctx)
  const domain = normalizeDomain(ctx.domain)
  let ip: string | null = null
  let reverseRecords: string[] = []
  let cnameRecords: string[] = []
  let html = ""
  let serverHeader = ""
  let poweredByHeader = ""
  void base.hosting_ip

  {
    const item = { ...base.hosting_ip }
    try {
      const result = await lookup(domain)
      ip = result.address
      ctx.cache.set("hosting.ip", ip)
      item.status = "done"
      item.issueCount = 0
      item.severity = "ok"
      item.summary = `Server IP: ${ip}`
      item.details = { reason: "hosting_ip_resolved", ip }
    } catch (error) {
      item.status = "failed"
      item.issueCount = 1
      item.severity = "critical"
      item.summary = "Server IP not resolved"
      item.details = { reason: "hosting_ip_unresolved", error: error instanceof Error ? error.message : "Unknown error" }
    }
    results.push(item)
  }

  try {
    cnameRecords = await resolveCname(domain)
  } catch {
    cnameRecords = []
  }

  {
    const item = { ...base.hosting_provider }
    if (!ip) {
      item.status = "done"
      item.issueCount = 0
      item.severity = "ok"
      item.summary = "Hosting provider not read"
      item.details = { reason: "hosting_provider_unavailable", signalType: "informational", provider: "Unknown" }
      results.push(item)
      return results
    }
    try {
      reverseRecords = await reverse(ip)
    } catch {
      reverseRecords = []
    }
    let provider = detectHostingProvider([...reverseRecords, ...cnameRecords])
    let organization = ""
    if (provider === "Unknown") {
      organization = await organizationOfIp(ctx, ip).catch(() => "")
      provider = providerName([...reverseRecords, ...cnameRecords], organization)
    }
    if (provider === "Unknown") {
      item.status = "done"
      item.issueCount = 0
      item.severity = "ok"
      item.summary = "Hosting provider not read"
      item.details = {
        reason: "hosting_provider_unknown",
        signalType: "informational",
        reverseRecords,
        cnameRecords,
        provider,
        organization,
      }
    } else {
      item.status = "done"
      item.issueCount = 0
      item.severity = "ok"
      item.summary = `Hosting provider: ${provider}`
      item.details = { reason: "hosting_provider_named", reverseRecords, cnameRecords, provider, organization }
      ctx.cache.set("hosting.provider", provider)
    }
    results.push(item)
  }

  {
    const item = { ...base.hosting_platform }
    let contentType = ""

    try {
      const document = await ensureCachedHomepage(ctx, pageUrl(ctx), "hosting_platform")
      html = document.html
      serverHeader = document.headers?.get("server") ?? ""
      poweredByHeader = document.headers?.get("x-powered-by") ?? ""
      contentType = document.headers?.get("content-type") ?? ""
    } catch {
      // Keep soft-fail behavior: platform inference can still be attempted from DNS/reverse signals.
    }

    const hostingProviderItem = results.find((result) => result.id === "hosting_provider")
    const currentProvider = String(hostingProviderItem?.details?.provider ?? "Unknown")
    if (hostingProviderItem && currentProvider === "Unknown") {
      const fromHeaders = detectHostingProvider([serverHeader, poweredByHeader])
      if (fromHeaders !== "Unknown") {
        hostingProviderItem.issueCount = 0
        hostingProviderItem.severity = "ok"
        hostingProviderItem.summary = `Hosting provider: ${fromHeaders}`
        hostingProviderItem.details = {
          ...(hostingProviderItem.details ?? {}),
          reason: "hosting_provider_named",
          reverseRecords,
          cnameRecords,
          provider: fromHeaders,
          serverHeader,
        }
        ctx.cache.set("hosting.provider", fromHeaders)
        ctx.onCheckFinished?.(hostingProviderItem)
      }
    }

    const platformMatch = detectManagedPlatform(
      reverseRecords,
      cnameRecords,
      serverHeader,
      poweredByHeader,
      html
    )
    const generator = extractMetaGenerator(html)
    const assetPathSignals = [
      html.includes("/_next/") ? "asset:_next" : null,
      html.includes("/_framer/") ? "asset:_framer" : null,
      html.includes("webflow.js") ? "asset:webflow_js" : null,
      html.includes("main.dart.js") ? "asset:flutter_dart" : null,
    ].filter(Boolean)
    const hasSignals = platformMatch.platform !== "Unknown" || platformMatch.signals.length > 0
    item.status = "done"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = hasSignals
      ? `Platform: ${platformMatch.platform} (${Math.round(platformMatch.confidence * 100)}%)`
      : "Platform not identified with enough confidence"
    item.details = {
      reason: hasSignals ? "hosting_platform_named" : "hosting_platform_undetermined",
      platform: platformMatch.platform,
      platformConfidence: platformMatch.confidence,
      confidence:
        platformMatch.confidence >= 0.75
          ? "high"
          : platformMatch.confidence >= 0.45
            ? "medium"
            : "low",
      managedLikelihood: platformMatch.managedLikelihood,
      architecture: platformMatch.architecture,
      signals: [...platformMatch.signals, ...assetPathSignals],
      serverHeader: serverHeader || "N/A",
      poweredByHeader: poweredByHeader || "N/A",
      generator: generator || "N/A",
      contentType: contentType || "N/A",
      cnameRecords,
    }
    ctx.cache.set("platform.name", platformMatch.platform)
    ctx.cache.set("platform.managedLikelihood", platformMatch.managedLikelihood)
    ctx.cache.set("platform.architecture", platformMatch.architecture)
    ctx.cache.set("platform.signals", item.details.signals)
    results.push(item)
  }

  {
    const item = { ...base.hosting_geolocation }
    if (!ip) {
      item.status = "done"
      item.issueCount = 1
      item.severity = "warning"
      item.summary = "Server location unavailable"
      item.details = {
        reason: "missing_ip",
        possibleCauses: ["The server IP was not resolved."],
        suggestedActions: ["Check the A and AAAA records, then scan again."],
      }
      results.push(item)
      return results
    }
    if (!services().ipWhois) {
      item.status = "done"
      item.issueCount = 0
      item.severity = "ok"
      item.summary = "Server location is not configured"
      item.details = { reason: "hosting_geo_not_configured", signalType: "informational", ip }
      results.push(item)
      return results
    }
    try {
      const data = await readIpRecord(ctx, ip)
      item.status = "done"
      const asnText = String(data.connection?.asn ?? "")
      const orgText = String(data.connection?.org ?? data.connection?.isp ?? "")
      const suspiciousAsnProvider = SUSPICIOUS_ASN_KEYWORDS.some((keyword) =>
        orgText.toLowerCase().includes(keyword)
      )
      item.issueCount = suspiciousAsnProvider ? 1 : 0
      item.severity = suspiciousAsnProvider ? "warning" : "ok"
      item.summary = `Server in ${data.country ?? "Unknown"}`
      item.details = {
        reason: "hosting_geo_seen",
        country: data.country,
        city: data.city,
        ip,
        asn: asnText || "N/A",
        isp: String(data.connection?.isp ?? "N/A"),
        organization: orgText || "N/A",
        asnReputation: suspiciousAsnProvider ? "watchlist_keyword_match" : "no_negative_signal",
      }
    } catch (error) {
      item.status = "done"
      item.issueCount = 1
      item.severity = "warning"
      item.summary = "Server location unavailable"
      item.details = {
        reason: "geo_lookup_failed",
        ip,
        error: error instanceof Error ? error.message : "Unknown error",
        possibleCauses: [
          "The location service did not answer.",
          "The location service limits requests.",
          "The service has no location for this IP.",
        ],
        suggestedActions: [
          "Scan again in a few minutes.",
          "Add a second location service.",
        ],
      }
    }
    results.push(item)
  }

  return results
}
