import { detectBotWall, type BotWallDetection } from "./bot-wall"
import { readLimitedText } from "./limited-text"
import { safeScanFetch, type RedirectStep } from "./security"
import type { ScanRuntimeContext } from "./types"

const READY_KEY = "http.document.ready"
const HOMEPAGE_BYTE_LIMIT = 512 * 1024

export type CachedHomepage = {
  html: string
  headers: Headers | null
  status: number | null
  botWall: BotWallDetection | null
  source: "fetch" | "browser" | null
  fetchDurationMs: number | null
  finalUrl: string | null
  /** Every answer of the first read, redirects included. */
  chain: RedirectStep[]
}

function emptyHomepage(): CachedHomepage {
  return {
    html: "",
    headers: null,
    status: null,
    botWall: null,
    source: null,
    fetchDurationMs: null,
    finalUrl: null,
    chain: [],
  }
}

export function getCachedHomepage(ctx: ScanRuntimeContext): CachedHomepage {
  if (!ctx.cache.get(READY_KEY)) return emptyHomepage()
  const headers = ctx.cache.get("http.headers")
  return {
    html: typeof ctx.cache.get("http.html") === "string" ? String(ctx.cache.get("http.html")) : "",
    headers: headers ? (headers as Headers) : null,
    status: typeof ctx.cache.get("http.status") === "number" ? Number(ctx.cache.get("http.status")) : null,
    botWall: (ctx.cache.get("http.botWall") as BotWallDetection | undefined) ?? null,
    source: (ctx.cache.get("http.html.source") as CachedHomepage["source"]) ?? null,
    fetchDurationMs:
      typeof ctx.cache.get("http.fetchDurationMs") === "number"
        ? Number(ctx.cache.get("http.fetchDurationMs"))
        : null,
    finalUrl: typeof ctx.cache.get("http.finalUrl") === "string" ? String(ctx.cache.get("http.finalUrl")) : null,
    chain: (ctx.cache.get("http.chain") as RedirectStep[] | undefined) ?? [],
  }
}

function storeHomepage(ctx: ScanRuntimeContext, document: CachedHomepage) {
  ctx.cache.set("http.html", document.html)
  ctx.cache.set("http.chain", document.chain)
  if (document.headers) ctx.cache.set("http.headers", document.headers)
  if (document.status !== null) ctx.cache.set("http.status", document.status)
  if (document.botWall) ctx.cache.set("http.botWall", document.botWall)
  else ctx.cache.delete("http.botWall")
  if (document.source) ctx.cache.set("http.html.source", document.source)
  if (document.fetchDurationMs !== null) ctx.cache.set("http.fetchDurationMs", document.fetchDurationMs)
  if (document.finalUrl) ctx.cache.set("http.finalUrl", document.finalUrl)
  else ctx.cache.delete("http.finalUrl")
  ctx.cache.set(READY_KEY, true)
}

export function readCachedFinalUrl(ctx: ScanRuntimeContext): string | null {
  const value = ctx.cache.get("http.finalUrl")
  return typeof value === "string" && value.length > 0 ? value : null
}

export function hostOfUrl(url: string | null | undefined): string | null {
  if (!url) return null
  try {
    return new URL(url).hostname.toLowerCase()
  } catch {
    return null
  }
}

export function withSubjectHost<T extends { details?: Record<string, unknown> }>(
  item: T,
  requestedHost: string,
  readHost: string | null
): T {
  if (!readHost || readHost === requestedHost) return item
  return { ...item, details: { ...(item.details ?? {}), subjectHost: readHost } }
}

export async function ensureCachedHomepage(
  ctx: ScanRuntimeContext,
  url: string,
  progressCheckId?: string
): Promise<CachedHomepage> {
  if (ctx.cache.get(READY_KEY)) return getCachedHomepage(ctx)

  let headers: Headers | null = null
  let html = ""
  let status: number | null = null
  let fetchDurationMs: number | null = null
  let finalUrl: string | null = null
  const chain: RedirectStep[] = []
  try {
    const startedAt = performance.now()
    const response = await safeScanFetch(url, { method: "GET", onHop: (step) => chain.push(step) })
    fetchDurationMs = Math.round(performance.now() - startedAt)
    headers = response.headers
    status = response.status
    finalUrl = response.url || null
    html = await readLimitedText(response, HOMEPAGE_BYTE_LIMIT)
  } catch {
    // Soft-fail: later checks can still run from DNS/reverse signals.
  }

  let wall = detectBotWall({ status: status ?? undefined, headers, html })
  let source: CachedHomepage["source"] = html || headers ? "fetch" : null
  const nodeWall = wall

  const browser = ctx.browser ?? { kind: "none" }
  if (nodeWall.detected && ctx.scanMode !== "passive" && browser.kind !== "none") {
    if (progressCheckId) ctx.onCheckProgress?.(progressCheckId, "bot-wall")
    try {
      const { fetchDocumentThroughBrowser } = await import("./runtime/playwright-runtime")
      const viaBrowser = await fetchDocumentThroughBrowser(url, { browser })
      if (viaBrowser.resolved && viaBrowser.html) {
        html = viaBrowser.html
        if (viaBrowser.headers) headers = viaBrowser.headers
        if (viaBrowser.status !== null) status = viaBrowser.status
        const after = detectBotWall({
          status: viaBrowser.status ?? undefined,
          headers: viaBrowser.headers,
          html: viaBrowser.html,
          title: viaBrowser.title,
        })
        wall = {
          detected: true,
          kind: nodeWall.kind ?? viaBrowser.kind,
          resolved: !after.detected,
        }
        if (after.detected) html = ""
        if (viaBrowser.finalUrl) finalUrl = viaBrowser.finalUrl
        source = "browser"
      } else if (viaBrowser.kind) {
        wall = { detected: true, kind: viaBrowser.kind, resolved: false }
      }
    } catch {
      // Keep the Node fetch result if Chromium cannot launch.
    }
  }

  const document: CachedHomepage = {
    html: wall.detected && !wall.resolved ? "" : html,
    headers,
    status,
    botWall: wall.detected ? wall : null,
    source,
    fetchDurationMs,
    finalUrl,
    chain,
  }
  storeHomepage(ctx, document)
  return document
}
