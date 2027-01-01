import type { ScanCheckResult } from "./types"

export type BotWallKind = "vercel_challenge" | "cloudflare_challenge" | "unknown_interstitial"

export type BotWallDetection = {
  detected: boolean
  kind: BotWallKind | null
  resolved: boolean
}

type HeaderSource = Headers | Record<string, string> | null | undefined

// Cloudflare also puts cdn-cgi/challenge-platform/scripts/jsd on pages it serves normally.
// Only the interstitial sets _cf_chl_opt and loads an orchestrate script.
const CLOUDFLARE_INTERSTITIAL = /_cf_chl_opt|cdn-cgi\/challenge-platform\/[^"'\s]*orchestrate\/|cf-browser-verification/

function headerValue(headers: HeaderSource, name: string): string {
  if (!headers) return ""
  // Scan answers come from undici, whose Headers is not the global class.
  if (typeof headers.get === "function") return (headers as Headers).get(name) ?? ""
  const lower = name.toLowerCase()
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lower) return value
  }
  return ""
}

export function detectBotWall(input: {
  status?: number
  headers?: HeaderSource
  html?: string
  title?: string
}): BotWallDetection {
  const html = input.html ?? ""
  const title = (input.title ?? "").trim()
  const mitigated = headerValue(input.headers, "x-vercel-mitigated").toLowerCase()
  const cfMitigated = headerValue(input.headers, "cf-mitigated").toLowerCase()
  const lowerHtml = html.toLowerCase()
  const lowerTitle = title.toLowerCase()

  if (mitigated === "challenge" || /vercel security checkpoint|we're verifying your browser/.test(lowerHtml) || lowerTitle.includes("verifying your browser")) {
    return { detected: true, kind: "vercel_challenge", resolved: false }
  }
  if (
    cfMitigated === "challenge"
    || lowerTitle.includes("just a moment")
    || CLOUDFLARE_INTERSTITIAL.test(lowerHtml)
  ) {
    return { detected: true, kind: "cloudflare_challenge", resolved: false }
  }
  if (
    (input.status === 403 || input.status === 429)
    && (lowerHtml.includes("security checkpoint") || lowerHtml.includes("verify you are human") || lowerHtml.includes("attention required"))
  ) {
    return { detected: true, kind: "unknown_interstitial", resolved: false }
  }
  return { detected: false, kind: null, resolved: true }
}

export function isBotWallResponse(response: Response, html?: string): boolean {
  return detectBotWall({
    status: response.status,
    headers: response.headers,
    html,
  }).detected
}

export function applyBotWallSkip(
  item: ScanCheckResult,
  wall: BotWallDetection,
  scope: "html" | "headers"
): ScanCheckResult {
  item.status = "done"
  item.issueCount = 0
  item.severity = "ok"
  item.summary =
    scope === "html"
      ? "HTML not read: a bot wall answered"
      : "Headers not judged: a challenge page answered"
  item.details = {
    reason: scope === "html" ? "html_blocked_by_bot_wall" : "headers_blocked_by_bot_wall",
    signalType: "informational",
    confidence: "high",
    botWall: wall.kind,
  }
  return item
}

export function botWallProviderLabel(kind: BotWallKind | null): string {
  if (kind === "vercel_challenge") return "Vercel"
  if (kind === "cloudflare_challenge") return "Cloudflare"
  return "anti-bot"
}
