import type { ScanCheckResult, ScanRuntimeContext } from "../types"
import { createCheckList } from "./progress"
import { getHostname, pageUrl, sha256 } from "./utils"
import { detectBotWall } from "../bot-wall"
import { ensureCachedHomepage } from "../http-cache"
import { readLimitedText } from "../limited-text"
import { safeScanFetch, type RedirectStep } from "../security"

type UaProfile = {
  id: "browser" | "googlebot" | "mobilebot"
  userAgent: string
}

export type UaScanResult = {
  id: UaProfile["id"]
  finalUrl: string
  finalHostname: string
  finalStatus: number
  chainLength: number
  title: string
  contentHash: string
  botWall: boolean
  botWallKind: string | null
}

const UA_PROFILES: UaProfile[] = [
  {
    id: "browser",
    userAgent:
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
  },
  {
    id: "googlebot",
    userAgent:
      "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
  },
  {
    id: "mobilebot",
    userAgent:
      "Mozilla/5.0 (Linux; Android 12; Pixel 6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36 (compatible; AdsBot-Google-Mobile; +http://www.google.com/mobile/adsbot.html)",
  },
]

function detectMetaRefresh(html: string): boolean {
  return /<meta[^>]+http-equiv=["']refresh["'][^>]+content=["'][^"']*url\s*=/i.test(html)
}

function detectLikelyJsRedirect(html: string): boolean {
  const patterns = [
    /(window|top|self)\.location(\.href)?\s*=\s*["']https?:\/\//i,
    /location\.replace\(\s*["']https?:\/\//i,
    /location\.assign\(\s*["']https?:\/\//i,
    /window\.open\(\s*["']https?:\/\//i,
  ]
  return patterns.some((pattern) => pattern.test(html))
}

function extractTitle(html: string): string {
  const match = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i)
  if (!match?.[1]) return ""
  return match[1].replace(/\s+/g, " ").trim()
}

async function scanWithUserAgent(url: string, profile: UaProfile): Promise<UaScanResult> {
  const chain: RedirectStep[] = []
  const response = await safeScanFetch(url, {
    method: "GET",
    headers: {
      "user-agent": profile.userAgent,
    },
    onHop: (step) => chain.push(step),
  })
  const finalUrl = chain[chain.length - 1]?.url ?? url
  const html = await readLimitedText(response, 120_000)
  const wall = detectBotWall({ status: response.status, headers: response.headers, html, title: extractTitle(html) })
  return {
    id: profile.id,
    finalUrl,
    finalHostname: new URL(finalUrl).hostname.toLowerCase(),
    finalStatus: response.status,
    chainLength: chain.length,
    title: extractTitle(html),
    contentHash: sha256(html.slice(0, 120_000)),
    botWall: wall.detected,
    botWallKind: wall.kind,
  }
}

export function compareUaScans(
  startHostname: string,
  browser: UaScanResult,
  bots: UaScanResult[]
): {
  issueCount: number
  severity: ScanCheckResult["severity"]
  summary: string
  details: Record<string, unknown>
} {
  const botExternalOnly = bots.some(
    (bot) =>
      bot.finalHostname !== startHostname &&
      browser.finalHostname === startHostname
  )
  const hostSet = new Set([browser.finalHostname, ...bots.map((bot) => bot.finalHostname)])
  const statusMismatch = bots.some((bot) => bot.finalStatus !== browser.finalStatus)
  const hashMismatch = bots.some(
    (bot) => bot.finalHostname === browser.finalHostname && bot.contentHash !== browser.contentHash
  )
  const titleMismatch = bots.some(
    (bot) => bot.finalHostname === browser.finalHostname && bot.title !== browser.title
  )
  const botComparisons = bots.map((bot) => {
    const diffs: string[] = []
    if (bot.finalHostname !== browser.finalHostname) diffs.push("hostname")
    if (bot.finalStatus !== browser.finalStatus) diffs.push("status")
    if (bot.contentHash !== browser.contentHash) diffs.push("hash")
    if (bot.title !== browser.title) diffs.push("title")
    return {
      id: bot.id,
      finalHostname: bot.finalHostname,
      finalStatus: bot.finalStatus,
      finalUrl: bot.finalUrl,
      diff: diffs.length > 0 ? diffs.join(", ") : "none",
    }
  })

  const wallInvolved = Boolean(browser.botWall || bots.some((bot) => bot.botWall))
  if (wallInvolved) {
    return {
      issueCount: 0,
      severity: "ok",
      summary: "User agents not compared: a bot wall answered",
      details: {
        reason: "ua_bot_wall",
        signalType: "informational",
        botWallKinds: [browser.botWallKind, ...bots.map((bot) => bot.botWallKind)].filter(Boolean),
        browserFinalHostname: browser.finalHostname,
        browserStatus: browser.finalStatus,
        browserFinalUrl: browser.finalUrl,
        browser,
        bots,
      },
    }
  }

  if (botExternalOnly) {
    return {
      issueCount: 1,
      severity: "critical",
      summary: "Possible cloaking: only bots are sent to another site",
      details: {
        reason: "bot_only_external_redirect",
        browserFinalHostname: browser.finalHostname,
        browserStatus: browser.finalStatus,
        browserFinalUrl: browser.finalUrl,
        botComparisons,
        browser,
        bots,
      },
    }
  }

  const suspiciousSignals = Number(hostSet.size > 1) + Number(statusMismatch) + Number(hashMismatch) + Number(titleMismatch)
  const severity: ScanCheckResult["severity"] =
    suspiciousSignals >= 3 ? "critical" : suspiciousSignals >= 1 ? "warning" : "ok"
  const issueCount = suspiciousSignals > 0 ? 1 : 0
  const summary =
    suspiciousSignals > 0
      ? "User agents get different answers (check for SEO cloaking)"
      : "Bots and browsers get the same answer"

  return {
    issueCount,
    severity,
    summary,
    details: {
      reason: suspiciousSignals > 0 ? "ua_divergence_detected" : "no_suspicious_divergence",
      suspiciousSignals,
      uniqueFinalHostnames: [...hostSet],
      statusMismatch,
      hashMismatch,
      titleMismatch,
      browserFinalHostname: browser.finalHostname,
      browserStatus: browser.finalStatus,
      browserFinalUrl: browser.finalUrl,
      botComparisons,
      browser,
      bots,
    },
  }
}

export async function runRedirectChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const results = createCheckList(ctx)
  const startHostname = getHostname(ctx.domain)
  void base.redirect_chain
  const homepage = await ensureCachedHomepage(ctx, pageUrl(ctx), "redirect_chain")
  const chain = homepage.chain

  {
    const item = { ...base.redirect_chain }
    item.status = "done"
    item.issueCount = chain.length > 4 ? 1 : 0
    item.severity = chain.length > 4 ? "warning" : "ok"
    item.summary = chain.length ? `${chain.length - 1} redirects` : "No redirect chain"
    item.details = {
      chain,
      reason: chain.length > 4 ? "redirect_chain_long" : "redirect_chain_ok",
      signalType: chain.length > 4 ? "suspicious_signal" : "informational",
    }
    results.push(item)
  }

  {
    const item = { ...base.redirect_external }
    const finalUrl = chain[chain.length - 1]?.url
    const finalHostname = finalUrl ? new URL(finalUrl).hostname : startHostname
    const isExternal = finalHostname !== startHostname
    // Offsite hop is a fact (other origin), not malware and not a brand allowlist.
    item.status = "done"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = isExternal ? `Redirects to another hostname: ${finalHostname}` : "No external redirect"
    item.details = {
      finalUrl,
      startHostname,
      finalHostname,
      reason: isExternal ? "redirect_external_offsite" : "redirect_external_none",
      signalType: "informational",
    }
    results.push(item)
  }

  {
    const item = { ...base.redirect_meta_js }
    try {
      const finalUrl = chain[chain.length - 1]?.url ?? pageUrl(ctx)
      if (homepage.status === null) throw new Error("Page not read")
      const html = homepage.html.slice(0, 120_000)
      const wall = homepage.botWall
      if (wall) {
        item.status = "done"
        item.issueCount = 0
        item.severity = "ok"
        item.summary = "Meta or JavaScript redirect not judged: a bot wall answered"
        item.details = {
          reason: "redirect_html_blocked_by_bot_wall",
          signalType: "informational",
          botWall: wall.kind,
          analyzedUrl: finalUrl,
        }
      } else {
      const hasMetaRefresh = detectMetaRefresh(html)
      const hasJsRedirect = detectLikelyJsRedirect(html)
      const issueCount = Number(hasMetaRefresh || hasJsRedirect)
      item.status = "done"
      item.issueCount = issueCount
      item.severity = issueCount ? "warning" : "ok"
      item.summary = issueCount
        ? "Possible meta or JavaScript redirect"
        : "No meta or JavaScript redirect"
      item.details = {
        hasMetaRefresh,
        hasJsRedirect,
        analyzedUrl: finalUrl,
        reason: issueCount ? "redirect_meta_js_detected" : "redirect_meta_js_ok",
        signalType: issueCount ? "suspicious_signal" : "informational",
      }
      }
    } catch (error) {
      item.status = "failed"
      item.issueCount = 1
      item.severity = "warning"
      item.summary = "HTML redirects not read"
      item.details = {
        reason: "redirect_html_unread",
        signalType: "technical_failure",
        error: error instanceof Error ? error.message : "Unknown error",
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.security_cloaking_hijack }
    try {
      const browserResult = await scanWithUserAgent(pageUrl(ctx), UA_PROFILES[0])
      const botResults = await Promise.all(
        UA_PROFILES.slice(1).map((profile) => scanWithUserAgent(pageUrl(ctx), profile))
      )
      const comparison = compareUaScans(startHostname, browserResult, botResults)
      item.status = "done"
      item.issueCount = comparison.issueCount
      item.severity = comparison.severity
      item.summary = comparison.summary
      item.details = comparison.details
    } catch (error) {
      item.status = "failed"
      item.issueCount = 1
      item.severity = "warning"
      item.summary = "User agents not compared"
      item.details = {
        reason: "ua_scan_failed",
        error: error instanceof Error ? error.message : "Unknown error",
      }
    }
    results.push(item)
  }

  return results
}
