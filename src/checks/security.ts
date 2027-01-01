import type { ScanCheckResult, ScanRuntimeContext } from "../types"
import { createCheckList } from "./progress"
import { normalizeDomain, pageUrl } from "./utils"
import { applyBotWallSkip, type BotWallDetection } from "../bot-wall"
import { ensureCachedHomepage, hostOfUrl, withSubjectHost } from "../http-cache"
import { services } from "../services"
import { assessPaymentSurface } from "../payment-surface"
import { aggregateThreatIntel, checkGoogleWebRisk, checkOpenPhish } from "../threat-intel"
import { safeScanFetch } from "../security"

const SUSPICIOUS_TERMS = [
  "login",
  "secure",
  "verify",
  "wallet",
  "bank",
  "update",
  "reset",
  "support",
  "signin",
]

const RISKY_TLDS = ["zip", "click", "country", "gq", "tk", "work"]
const TRACKER_PATTERNS = [
  "google-analytics",
  "googletagmanager",
  "doubleclick",
  "facebook.net",
  "connect.facebook.com",
  "hotjar",
  "segment",
  "clarity.ms",
  "mixpanel",
  "adservice",
]

type EmbedCategory = "ads" | "analytics" | "cdn" | "social" | "video" | "unknown"
type EmbedRiskLevel = "low" | "medium" | "high"
type EmbedElementType = "script" | "iframe" | "img" | "link" | "form"

type EmbedFinding = {
  elementType: EmbedElementType
  source: string
  host: string | null
  sameSite: boolean
  provider: string
  category: EmbedCategory
  riskLevel: EmbedRiskLevel
  reason: string
}

type EmbedRiskContext = {
  managedLikelihood: "high" | "medium" | "low"
  managedSignals: string[]
  platformName: string
}

function trackerToProvider(pattern: string): string {
  const lower = pattern.toLowerCase()
  if (lower.includes("google") || lower.includes("doubleclick")) return "Google Ads/Analytics"
  if (lower.includes("facebook")) return "Meta"
  if (lower.includes("hotjar")) return "Hotjar"
  if (lower.includes("clarity")) return "Microsoft Clarity"
  if (lower.includes("segment")) return "Segment"
  if (lower.includes("mixpanel")) return "Mixpanel"
  return "Other"
}

function extractAttrValues(html: string, attrName: string): string[] {
  const regex = new RegExp(`${attrName}=["']([^"']+)["']`, "gi")
  const values: string[] = []
  let match = regex.exec(html)
  while (match) {
    values.push(match[1])
    match = regex.exec(html)
  }
  return values
}

function extractTagAttrValues(
  html: string,
  tagName: string,
  attrName: string
): string[] {
  const regex = new RegExp(
    `<${tagName}\\b[^>]*\\s${attrName}=["']([^"']+)["'][^>]*>`,
    "gi"
  )
  const values: string[] = []
  let match = regex.exec(html)
  while (match) {
    values.push(match[1])
    match = regex.exec(html)
  }
  return values
}

/**
 * Files a visitor can be handed by a click. A script or an icon the page loads for itself is not a download,
 * and a browser opens a linked .js as text unless the link asks to save it.
 */
export function riskyDownloadLinks(html: string): string[] {
  const links = new Set<string>()
  for (const [tag] of html.matchAll(/<(?:a|area)\b[^>]*>/gi)) {
    const href = /\shref=["']([^"']+)["']/i.exec(tag)?.[1]?.trim()
    if (!href) continue
    const saved = /\sdownload(?=[\s=>/])/i.test(tag)
    const program = /\.(?:exe|msi|scr|vbs|dmg|apk|bat)(?:[?#]|$)/i.test(href)
    const script = saved && /\.js(?:[?#]|$)/i.test(href)
    if (program || script || /^data:/i.test(href)) links.add(href)
  }
  return [...links]
}

/**
 * Links that look built to deceive. A software site links many programs, so their number proves nothing:
 * the same link must hide its type behind a document name and come from a place nobody vouches for.
 */
export function deceptiveDownloadLinks(links: string[], page: string): string[] {
  return links.filter((link) => {
    let url: URL
    try {
      url = new URL(link, page)
    } catch {
      return false
    }
    const disguised = /\.(?:pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|zip)(?:\s|%20|_)*\.(?:exe|msi|scr|vbs|bat|apk|dmg)$/i.test(url.pathname)
    const bareAddress = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(url.hostname) || url.hostname.startsWith("[")
    return disguised && (url.protocol === "http:" || bareAddress)
  })
}

function getHostnameSafe(urlLike: string): string | null {
  try {
    if (!/^https?:\/\//i.test(urlLike)) return null
    return new URL(urlLike).hostname.toLowerCase()
  } catch {
    return null
  }
}

function isSameSiteHost(baseHost: string, candidateHost: string | null): boolean {
  if (!candidateHost) return true
  return candidateHost === baseHost || candidateHost.endsWith(`.${baseHost}`)
}

function classifyEmbedProvider(source: string, host: string | null): {
  provider: string
  category: EmbedCategory
} {
  const joined = `${source} ${host ?? ""}`.toLowerCase()
  if (/framer|framerusercontent|framer\.website/.test(joined)) {
    return { provider: "Framer", category: "cdn" }
  }
  if (/webflow|webflow\.com/.test(joined)) {
    return { provider: "Webflow", category: "cdn" }
  }
  if (/wix|wixstatic|wixsite/.test(joined)) {
    return { provider: "Wix", category: "cdn" }
  }
  if (/doubleclick|googlesyndication|adservice|taboola|outbrain|criteo/.test(joined)) {
    return { provider: "Ads Network", category: "ads" }
  }
  if (/google-analytics|googletagmanager|segment|mixpanel|clarity|hotjar|matomo/.test(joined)) {
    return { provider: "Analytics", category: "analytics" }
  }
  if (/facebook|instagram|tiktok|x\.com|twitter|linkedin|pinterest/.test(joined)) {
    return { provider: "Social", category: "social" }
  }
  if (/youtube|vimeo|dailymotion|player/.test(joined)) {
    return { provider: "Video", category: "video" }
  }
  if (/cloudflare|cloudfront|akamai|fastly|jsdelivr|unpkg|cdn/.test(joined)) {
    return { provider: "CDN", category: "cdn" }
  }
  return { provider: "Unknown", category: "unknown" }
}

function isManagedTrustedHost(host: string | null, context: EmbedRiskContext): boolean {
  if (!host) return true
  const normalized = host.toLowerCase()
  const joinedSignals = context.managedSignals.join(" ").toLowerCase()
  const managedHostPatterns = [
    "framerusercontent",
    "framer.website",
    "webflow",
    "wixstatic",
    "wixsite",
    "cloudfront.net",
    "amazonaws.com",
    "jsdelivr.net",
    "unpkg.com",
    "gstatic.com",
    "googleapis.com",
    "vercel-insights.com",
  ]
  if (managedHostPatterns.some((pattern) => normalized.includes(pattern))) return true
  if (joinedSignals.length > 0 && joinedSignals.includes(normalized.split(".")[0])) return true
  return context.platformName !== "Unknown" && normalized.includes(context.platformName.toLowerCase())
}

function scoreEmbedRisk(
  source: string,
  sameSite: boolean,
  category: EmbedCategory,
  elementType: EmbedElementType,
  host: string | null,
  context: EmbedRiskContext
): { riskLevel: EmbedRiskLevel; reason: string } {
  const lower = source.toLowerCase()
  if (lower.startsWith("javascript:") || lower.startsWith("data:")) {
    return { riskLevel: "high", reason: "The URI can run code inline" }
  }
  if (!sameSite && (elementType === "iframe" || elementType === "form")) {
    return { riskLevel: "high", reason: "Sensitive element on another domain" }
  }
  if (!sameSite && category === "unknown") {
    if (context.managedLikelihood === "high" && isManagedTrustedHost(host, context)) {
      return { riskLevel: "low", reason: "Known supplier of the platform" }
    }
    if (context.managedLikelihood === "high") {
      return { riskLevel: "medium", reason: "Unknown host on a managed platform" }
    }
    return { riskLevel: "high", reason: "Unknown third party" }
  }
  if (!sameSite && (category === "ads" || category === "analytics" || category === "social")) {
    return { riskLevel: "medium", reason: "Tracking, ads or social third party" }
  }
  if (!sameSite) {
    return { riskLevel: "medium", reason: "Third-party resource" }
  }
  return { riskLevel: "low", reason: "First-party or trusted resource" }
}

function buildEmbedRiskProfile(
  html: string,
  baseHost: string,
  context: EmbedRiskContext
): {
  findings: EmbedFinding[]
  externalCount: number
  highRiskCount: number
  mediumRiskCount: number
  topProviders: string[]
} {
  const findings: EmbedFinding[] = []
  const collect = (elementType: EmbedElementType, values: string[]) => {
    for (const source of values) {
      const host = getHostnameSafe(source)
      const sameSite = isSameSiteHost(baseHost, host)
      const { provider, category } = classifyEmbedProvider(source, host)
      const risk = scoreEmbedRisk(source, sameSite, category, elementType, host, context)
      findings.push({
        elementType,
        source,
        host,
        sameSite,
        provider,
        category,
        riskLevel: risk.riskLevel,
        reason: risk.reason,
      })
    }
  }

  collect("script", extractTagAttrValues(html, "script", "src"))
  collect("iframe", extractTagAttrValues(html, "iframe", "src"))
  collect("img", extractTagAttrValues(html, "img", "src"))
  collect("link", extractTagAttrValues(html, "link", "href"))
  collect("form", extractTagAttrValues(html, "form", "action"))

  const externalFindings = findings.filter((item) => !item.sameSite)
  const highRiskFindings = findings.filter((item) => item.riskLevel === "high")
  const mediumRiskFindings = findings.filter((item) => item.riskLevel === "medium")
  const providerCount = new Map<string, number>()
  for (const item of findings) {
    providerCount.set(item.provider, (providerCount.get(item.provider) ?? 0) + 1)
  }
  const topProviders = [...providerCount.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([provider]) => provider)

  return {
    findings,
    externalCount: externalFindings.length,
    highRiskCount: highRiskFindings.length,
    mediumRiskCount: mediumRiskFindings.length,
    topProviders,
  }
}

export function readSetCookies(headers: Headers): string[] {
  if (typeof headers.getSetCookie === "function") {
    return headers.getSetCookie().map((value) => value.trim()).filter(Boolean)
  }
  const raw = headers.get("set-cookie")
  return raw ? [raw] : []
}

function cookieFlag(cookie: string, flag: string): boolean {
  const parts = cookie.split(";").slice(1).map((part) => part.trim().toLowerCase())
  return parts.some((part) => part === flag || part.startsWith(`${flag}=`))
}

export function missingCookieFlags(cookies: string[]): string[] {
  const missing = new Set<string>()
  for (const cookie of cookies) {
    if (!cookieFlag(cookie, "secure")) missing.add("Secure")
    if (!cookieFlag(cookie, "httponly")) missing.add("HttpOnly")
    if (!cookieFlag(cookie, "samesite")) missing.add("SameSite")
  }
  return [...missing]
}

/**
 * Words that a hacked page shows its visitors. Scripts are left out: they carry interface texts and data.
 * Whole words only, or "specialist" would name a drug. A pharmacy is not spam.
 */
export function seoSpamSignals(html: string) {
  const shown = html.toLowerCase().replace(/<script\b[\s\S]*?<\/script\s*>/g, " ")
  return {
    hiddenKeywordSpam: /(display\s*:\s*none|visibility\s*:\s*hidden)[^<]*\b(casino|viagra|cialis|loans?|bet)\b/.test(shown),
    pharmaSpam: /\b(viagra|cialis|levitra)\b/.test(shown),
    hackedKeywords: /\b(hacked by|defaced by|cheap seo)\b|\bindex of \//.test(shown),
    sneakyRedirect: /meta[^>]+http-equiv=["']refresh["'][^>]+url=/.test(shown),
  }
}

export async function runSecurityChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const domain = normalizeDomain(ctx.domain)
  const results = createCheckList(ctx)
  const lowerDomain = domain.toLowerCase()
  const baseUrl = pageUrl(ctx)
  const requestedHost = new URL(baseUrl).hostname.toLowerCase()
  let documentHost = requestedHost
  const managedLikelihood = String(ctx.cache.get("platform.managedLikelihood") ?? "low") as "high" | "medium" | "low"
  const platformName = String(ctx.cache.get("platform.name") ?? "Unknown")
  const managedSignals = Array.isArray(ctx.cache.get("platform.signals"))
    ? (ctx.cache.get("platform.signals") as string[])
    : []
  const embedContext: EmbedRiskContext = {
    managedLikelihood,
    managedSignals,
    platformName,
  }

  let html = ""
  let headers: Headers | null = null
  let fetchError: string | null = null
  let botWall: BotWallDetection | null = null
  try {
    void base.security_headers
    const document = await ensureCachedHomepage(ctx, baseUrl, "security_headers")
    html = document.html
    headers = document.headers
    botWall = document.botWall
    documentHost = hostOfUrl(document.finalUrl) ?? requestedHost
  } catch (error) {
    fetchError = error instanceof Error ? error.message : "Unknown error"
  }

  const fillMissingHtml = (item: ScanCheckResult, summary: string): boolean => {
    if (html) return false
    if (botWall?.detected && !botWall.resolved) {
      applyBotWallSkip(item, botWall, "html")
      return true
    }
    item.status = "failed"
    item.issueCount = 1
    item.severity = "warning"
    item.summary = summary
    item.details = { reason: "missing_html", error: fetchError ?? undefined }
    return true
  }

  {
    const item = { ...base.security_headers }
    if (botWall?.detected && !botWall.resolved) {
      applyBotWallSkip(item, botWall, "headers")
    } else if (!headers) {
      item.status = "failed"
      item.issueCount = 1
      item.severity = "warning"
      item.summary = "Security headers unavailable"
      item.details = { reason: "fetch_failed", error: fetchError ?? undefined }
    } else {
      const requiredHeaders = [
        "content-security-policy",
        "strict-transport-security",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
      ]
      const missing = requiredHeaders.filter((key) => !headers.get(key))
      item.status = "done"
      item.issueCount = missing.length
      item.severity = missing.length > 0 ? "warning" : "ok"
      item.summary = missing.length
        ? managedLikelihood === "high"
          ? `Missing headers: ${missing.length} (managed platform: ${platformName})`
          : `Missing headers: ${missing.length}`
        : "Main security headers present"
      item.details = {
        reason: missing.length === 0
          ? "hardening_ok"
          : managedLikelihood === "high"
            ? "hardening_gap_managed"
            : "hardening_gap_general",
        missingHeaders: missing,
        managedLikelihood,
        platformName,
      }
      try {
        if (!botWall) {
          const optionsResponse = await safeScanFetch(baseUrl, { method: "OPTIONS" })
          const allow = optionsResponse.headers.get("allow") ?? optionsResponse.headers.get("access-control-allow-methods") ?? ""
          item.details.httpAllow = allow || null
          const traceResponse = await safeScanFetch(baseUrl, { method: "TRACE" })
          item.details.httpTraceEnabled = traceResponse.status < 400
        }
      } catch {
        item.details.httpAllow = item.details.httpAllow ?? null
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.security_embed_inventory }
    if (!fillMissingHtml(item, "Embeds not read")) {
      const scriptSrc = extractAttrValues(html, "src")
      const inlineScriptCount = (html.match(/<script(?![^>]*\ssrc=)/gi) ?? []).length
      const allExternalHosts = [...new Set(scriptSrc.map(getHostnameSafe).filter(Boolean))] as string[]
      const thirdPartyHosts = allExternalHosts.filter((host) => !isSameSiteHost(documentHost, host))
      const iframeCount = (html.match(/<iframe\b/gi) ?? []).length
      const embedProfile = buildEmbedRiskProfile(html, documentHost, embedContext)
      item.status = "done"
      item.issueCount = thirdPartyHosts.length > 12 || iframeCount > 8 ? 1 : 0
      item.severity = item.issueCount > 0 ? "warning" : "ok"
      item.summary = `Third-party embeds: ${thirdPartyHosts.length}`
      item.details = {
        reason: thirdPartyHosts.length > 0 ? "embed_third_party_present" : "embed_inventory_ok",
        thirdPartyHosts,
        inlineScriptCount,
        externalHostCount: allExternalHosts.length,
        iframeCount,
        highRiskEmbedCount: embedProfile.highRiskCount,
        mediumRiskEmbedCount: embedProfile.mediumRiskCount,
        topProviders: embedProfile.topProviders,
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.security_embed_risk_profile }
    if (!fillMissingHtml(item, "Embed risk not read")) {
      const embedProfile = buildEmbedRiskProfile(html, documentHost, embedContext)
      const suspicious = Number(embedProfile.highRiskCount > 0) + Number(embedProfile.mediumRiskCount >= 6)
      item.status = "done"
      item.issueCount = suspicious > 0 ? 1 : 0
      item.severity =
        embedProfile.highRiskCount >= 2
          ? "critical"
          : suspicious > 0
            ? "warning"
            : "ok"
      item.summary =
        embedProfile.highRiskCount > 0
          ? `High-risk embeds: ${embedProfile.highRiskCount}`
          : embedProfile.mediumRiskCount > 0
            ? `Embeds to check: ${embedProfile.mediumRiskCount}`
            : "No risky external embed"
      item.details = {
        reason:
          embedProfile.highRiskCount > 0
            ? "embed_risk_high"
            : embedProfile.mediumRiskCount > 0
              ? "embed_risk_medium"
              : "embed_risk_ok",
        externalCount: embedProfile.externalCount,
        highRiskCount: embedProfile.highRiskCount,
        mediumRiskCount: embedProfile.mediumRiskCount,
        managedContext: {
          managedLikelihood,
          platformName,
        },
        topProviders: embedProfile.topProviders,
        findings: embedProfile.findings.slice(0, 80),
      }
      ctx.cache.set("security.embedRiskProfile", item.details)
    }
    results.push(item)
  }

  {
    const item = { ...base.security_tracker_signals }
    if (!fillMissingHtml(item, "Trackers not read")) {
      const lowerHtml = html.toLowerCase()
      const matched = TRACKER_PATTERNS.filter((pattern) => lowerHtml.includes(pattern))
      const providerLabels = [...new Set(matched.map(trackerToProvider))]
      item.status = "done"
      item.issueCount = matched.length > 4 ? 1 : 0
      item.severity = matched.length > 8 ? "critical" : matched.length > 4 ? "warning" : "ok"
      item.summary = matched.length
        ? `Trackers and ads: ${matched.length}`
        : "No tracker seen"
      item.details = {
        reason: matched.length > 0 ? "tracker_signals_present" : "tracker_signals_ok",
        matchedTrackers: matched,
        providerLabels,
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.security_form_risk }
    if (!fillMissingHtml(item, "Forms not read")) {
      const lowerHtml = html.toLowerCase()
      const hasPasswordInput = /type=["']password["']/i.test(lowerHtml)
      const formActions = extractAttrValues(lowerHtml, "action")
      const externalFormActions = formActions.filter((action) => {
        const host = getHostnameSafe(action)
        return host && !isSameSiteHost(documentHost, host)
      })
      const hasMixedContent = /action=["']http:\/\//i.test(lowerHtml)
      const suspicious = Number(hasPasswordInput && externalFormActions.length > 0) + Number(hasMixedContent)
      item.status = "done"
      item.issueCount = suspicious > 0 ? 1 : 0
      item.severity = suspicious >= 2 ? "critical" : suspicious === 1 ? "warning" : "ok"
      item.summary = suspicious > 0 ? "A form sends credentials to another site" : "Forms look regular"
      item.details = {
        reason: suspicious > 0 ? "form_exfiltration_risk" : "form_behavior_ok",
        hasPasswordInput,
        externalFormActions,
        hasMixedContent,
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.security_download_risk }
    if (!fillMissingHtml(item, "Downloads not read")) {
      const risky = riskyDownloadLinks(html)
      const deceptive = deceptiveDownloadLinks(risky, `https://${documentHost}/`)
      item.status = "done"
      item.issueCount = risky.length > 0 ? 1 : 0
      item.severity = deceptive.length > 0 ? "critical" : risky.length > 0 ? "warning" : "ok"
      item.summary =
        deceptive.length > 0
          ? "A program is linked under a document name"
          : risky.length > 0
            ? "Links to programs that can be risky"
            : "No suspicious download"
      item.details = {
        reason: deceptive.length > 0 ? "download_risk_deceptive" : risky.length > 0 ? "download_risk_present" : "download_risk_ok",
        riskyLinks: [...new Set([...deceptive, ...risky])].slice(0, 10),
        totalRiskyLinks: risky.length,
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.security_cookie_flags }
    if (botWall?.detected && !botWall.resolved) {
      applyBotWallSkip(item, botWall, "headers")
    } else {
    const cookies = headers ? readSetCookies(headers) : []
    if (!headers || cookies.length === 0) {
      item.status = "done"
      item.issueCount = 0
      item.severity = "ok"
      item.summary = "No Set-Cookie on the response"
      item.details = { reason: "no_set_cookie_header" }
    } else {
      const missingFlags = missingCookieFlags(cookies)
      item.status = "done"
      item.issueCount = missingFlags.length
      item.severity = missingFlags.length > 0 ? "warning" : "ok"
      item.summary = missingFlags.length
        ? `Cookies without flags: ${missingFlags.join(", ")}`
        : "Secure, HttpOnly and SameSite flags present"
      item.details = {
        reason: missingFlags.length > 0 ? "cookie_flags_missing" : "cookie_flags_ok",
        missingFlags,
        cookieCount: cookies.length,
      }
    }
    }
    results.push(item)
  }

  {
    const item = { ...base.security_phishing }
    const hasPunycode = lowerDomain.includes("xn--")
    const hasManyHyphens = (lowerDomain.match(/-/g) ?? []).length >= 3
    const hasSuspiciousKeyword = SUSPICIOUS_TERMS.some((term) => lowerDomain.includes(term))
    const score = Number(hasPunycode) + Number(hasManyHyphens) + Number(hasSuspiciousKeyword)
    item.status = "done"
    item.issueCount = score > 0 ? 1 : 0
    item.severity = score >= 2 ? "critical" : score === 1 ? "warning" : "ok"
    item.summary = score > 0 ? "The name has a phishing-like pattern" : "No phishing pattern in the name"
    item.details = {
      reason: score > 0 ? "name_shape_signal" : "name_shape_clean",
      hasPunycode,
      hasManyHyphens,
      hasSuspiciousKeyword,
    }
    results.push(item)
  }

  {
    const item = { ...base.security_reputation }
    const tld = lowerDomain.split(".").pop() ?? ""
    const isRiskyTld = RISKY_TLDS.includes(tld)
    item.status = "done"
    item.issueCount = isRiskyTld ? 1 : 0
    item.severity = isRiskyTld ? "warning" : "ok"
    item.summary = isRiskyTld ? `TLD with a high abuse history (.${tld})` : "No negative signal from the TLD"
    item.details = { reason: isRiskyTld ? "tld_risky" : "tld_clean", tld, isRiskyTld }
    results.push(item)
  }

  {
    const item = { ...base.security_web_risk }
    if (ctx.includeWebRisk === false) {
      item.status = "done"
      item.issueCount = 0
      item.severity = "ok"
      item.summary = "Google Web Risk is not part of a guest scan"
      item.details = {
        reason: "web_risk_skipped_tier",
        signalType: "informational",
        confidence: "low",
        evidence: [],
      }
    } else {
      const webRiskApiKey = (services().googleWebRiskKey ?? "").trim()
      if (!webRiskApiKey) {
        item.status = "done"
        item.issueCount = 0
        item.severity = "ok"
        item.summary = "Google Web Risk unavailable"
        item.details = {
          reason: "web_risk_not_configured",
          signalType: "informational",
          confidence: "low",
          evidence: [],
        }
      } else {
        try {
          const lookup = await checkGoogleWebRisk(ctx, baseUrl, webRiskApiKey)
          const hasThreat = lookup.matchedThreatTypes.length > 0
          item.status = "done"
          item.issueCount = hasThreat ? 1 : 0
          item.severity = hasThreat ? "warning" : "ok"
          item.summary = hasThreat
            ? `Google Web Risk hit: ${lookup.matchedThreatTypes.join(", ")}`
            : "Google Web Risk: no known threat"
          item.details = {
            reason: hasThreat ? "web_risk_hit" : "web_risk_clean",
            signalType: hasThreat ? "suspicious_signal" : "informational",
            confidence: hasThreat ? "high" : "medium",
            checkedUri: baseUrl,
            threatTypes: lookup.matchedThreatTypes,
            expireTime: lookup.expireTime,
            evidence: hasThreat
              ? lookup.matchedThreatTypes.map((threatType) => ({
                kind: "threat_type",
                value: threatType,
                source: "google_web_risk",
              }))
              : [],
            provenance: [lookup.provenance],
          }
        } catch (error) {
          item.status = "failed"
          item.issueCount = 0
          item.severity = "ok"
          item.summary = "Google Web Risk not read"
          item.details = {
            reason: "web_risk_request_failed",
            signalType: "technical_failure",
            confidence: "low",
            error: error instanceof Error ? error.message : "Unknown error",
            checkedUri: baseUrl,
            evidence: [],
          }
        }
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.security_openphish }
    const feedUrl = services().openPhishFeedUrl
    if (!feedUrl) {
      item.status = "done"
      item.issueCount = 0
      item.severity = "ok"
      item.summary = "OpenPhish is not configured"
      item.details = { reason: "openphish_not_configured", signalType: "informational", confidence: "low", evidence: [] }
    } else try {
      const lookup = await checkOpenPhish(ctx, baseUrl, feedUrl)

      item.status = "done"
      if (lookup.matchType === "exact_url") {
        item.issueCount = 1
        item.severity = "warning"
        item.summary = "OpenPhish: the URL is in the feed"
        item.details = {
          reason: "openphish_exact_hit",
          signalType: "suspicious_signal",
          confidence: "high",
          checkedUri: baseUrl,
          matchedEntry: lookup.matchedEntry,
          matchType: "exact_url",
          evidence: lookup.matchedEntry ? [{ kind: "feed_entry", value: lookup.matchedEntry, source: "openphish_feed" }] : [],
          provenance: [lookup.provenance],
        }
      } else if (lookup.matchType === "host_only") {
        item.issueCount = 1
        item.severity = "warning"
        item.summary = "OpenPhish: the host is in the feed"
        item.details = {
          reason: "openphish_host_hit",
          signalType: "suspicious_signal",
          confidence: "medium",
          checkedUri: baseUrl,
          matchedEntry: lookup.matchedEntry,
          matchType: "host_only",
          evidence: lookup.matchedEntry ? [{ kind: "feed_entry", value: lookup.matchedEntry, source: "openphish_feed" }] : [],
          provenance: [lookup.provenance],
        }
      } else {
        item.issueCount = 0
        item.severity = "ok"
        item.summary = "OpenPhish: no match in the feed"
        item.details = {
          reason: "openphish_clean",
          signalType: "informational",
          confidence: "medium",
          checkedUri: baseUrl,
          evidence: [],
          provenance: [lookup.provenance],
        }
      }
    } catch (error) {
      item.status = "failed"
      item.issueCount = 1
      item.severity = "warning"
      item.summary = "OpenPhish unavailable"
      item.details = {
        reason: "openphish_feed_unavailable",
        signalType: "technical_failure",
        confidence: "low",
        checkedUri: baseUrl,
        error: error instanceof Error ? error.message : "Unknown error",
        evidence: [],
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.security_threat_consensus }
    try {
      const consensus = await aggregateThreatIntel(ctx, baseUrl)
      const nothingAsked = consensus.signals.every((signal) => signal.provenance.source === "not_configured")
      item.status = "done"
      item.issueCount = consensus.decision === "clean" ? 0 : 1
      item.severity =
        consensus.decision === "confirmed"
          ? (consensus.confidence === "high" ? "critical" : "warning")
          : consensus.decision === "watch"
            ? "warning"
            : "ok"
      item.summary =
        consensus.decision === "confirmed"
          ? "Threat lists: risk confirmed"
          : consensus.decision === "watch"
            ? "Threat lists: to be checked"
            : nothingAsked
              ? "No threat list is configured"
              : "Threat lists: no match"
      item.details = {
        reason:
          consensus.decision === "confirmed"
            ? "threat_consensus_confirmed"
            : consensus.decision === "watch"
              ? "threat_consensus_watch"
              : nothingAsked
                ? "threat_consensus_not_configured"
                : "threat_consensus_clean",
        signalType:
          consensus.decision === "confirmed"
            ? "confirmed_risk"
            : consensus.decision === "watch"
              ? "suspicious_signal"
              : "informational",
        confidence: consensus.confidence,
        decision: consensus.decision,
        providers: consensus.signals,
        evidence: consensus.evidence,
        provenance: consensus.provenance,
      }
    } catch (error) {
      item.status = "failed"
      item.issueCount = 1
      item.severity = "warning"
      item.summary = "Threat lists unavailable"
      item.details = {
        reason: "threat_consensus_failed",
        signalType: "technical_failure",
        confidence: "low",
        error: error instanceof Error ? error.message : "Unknown error",
        evidence: [],
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.security_seo_spam_signals }
    if (!fillMissingHtml(item, "SEO spam not read")) {
      const { hiddenKeywordSpam, pharmaSpam, hackedKeywords, sneakyRedirect } = seoSpamSignals(html)
      const signalCount =
        Number(hiddenKeywordSpam) +
        Number(pharmaSpam) +
        Number(hackedKeywords) +
        Number(sneakyRedirect)
      item.status = "done"
      item.issueCount = signalCount > 0 ? 1 : 0
      item.severity = signalCount >= 2 ? "critical" : signalCount === 1 ? "warning" : "ok"
      item.summary =
        signalCount > 0
          ? "Signs of SEO spam"
          : "No sign of SEO spam"
      item.details = {
        reason: signalCount > 0 ? "seo_spam_or_hacked_indicator" : "seo_spam_clean",
        hiddenKeywordSpam,
        pharmaSpam,
        hackedKeywords,
        sneakyRedirect,
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.security_content_signals }
    if (!fillMissingHtml(item, "Content not read")) {
      const lowerHtml = html.toLowerCase()
      const hasPasswordInput = /type=["']password["']/i.test(lowerHtml)
      const hasUrgencyWords = /urgent|immediately|suspend|verify now|account locked/i.test(lowerHtml)
      const hasCryptoBait = /airdrop|seed phrase|private key|metamask/i.test(lowerHtml)
      const signalCount = Number(hasPasswordInput && hasUrgencyWords) + Number(hasCryptoBait)
      item.status = "done"
      item.issueCount = signalCount > 0 ? 1 : 0
      item.severity = signalCount >= 2 ? "critical" : signalCount === 1 ? "warning" : "ok"
      item.summary = signalCount > 0 ? "Content with social-engineering signals" : "No suspicious content signal"
      item.details = {
        reason: signalCount > 0 ? "content_signals_present" : "content_signals_clean",
        hasPasswordInput,
        hasUrgencyWords,
        hasCryptoBait,
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.security_payment_surface }
    if (!html) {
      if (botWall?.detected && !botWall.resolved) {
        applyBotWallSkip(item, botWall, "html")
      } else {
        item.status = "done"
        item.issueCount = 0
        item.severity = "ok"
        item.summary = "Document not read"
        item.details = { reason: "payment_surface_unavailable", signalType: "informational" }
      }
    } else {
      const surface = assessPaymentSurface(html, documentHost)
      const ambiguous = surface.reason === "payment_checkout_ambiguous"
      item.status = "done"
      item.issueCount = ambiguous ? 1 : 0
      item.severity = ambiguous ? "warning" : "ok"
      item.summary = ambiguous
        ? surface.ambiguousHosts.join(", ")
        : surface.providers.join(", ")
      item.details = {
        reason: surface.reason,
        signalType: ambiguous ? "suspicious_signal" : "informational",
        providers: surface.providers,
        hosts: surface.hosts,
        ambiguousHosts: surface.ambiguousHosts,
        checkoutLanding: surface.checkoutLanding,
        subjectHost: documentHost,
      }
    }
    results.push(item)
  }

  const pageDocumentIds = new Set([
    "security_headers",
    "security_embed_inventory",
    "security_embed_risk_profile",
    "security_tracker_signals",
    "security_form_risk",
    "security_download_risk",
    "security_cookie_flags",
    "security_seo_spam_signals",
    "security_content_signals",
    "security_payment_surface",
  ])
  return results.map((item) =>
    pageDocumentIds.has(item.id) ? withSubjectHost(item, requestedHost, documentHost) : item
  )
}
