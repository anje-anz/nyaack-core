import type { ScanCheckResult, ScanRuntimeContext } from "../types"
import { createCheckList } from "./progress"
import { pageUrl, sha256 } from "./utils"
import { botWallProviderLabel } from "../bot-wall"
import { ensureCachedHomepage, hostOfUrl, withSubjectHost } from "../http-cache"
import { extractShareImageUrl } from "../share-image"

export async function runContentChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const results = createCheckList(ctx)
  const item = { ...base.content_hash }
  try {
    const document = await ensureCachedHomepage(ctx, pageUrl(ctx), "content_hash")
    if (!document.html) {
      const wall = document.botWall
      item.status = "done"
      item.issueCount = 0
      item.severity = "ok"
      item.summary = wall
        ? `HTML fingerprint unavailable (${botWallProviderLabel(wall.kind)})`
        : "HTML fingerprint unavailable"
      item.details = {
        reason: wall ? "content_hash_blocked_by_bot_wall" : "content_hash_missing_html",
        signalType: "informational",
        botWall: wall?.kind ?? null,
      }
      results.push(item)
      return results
    }
    const hash = sha256(document.html)
    ctx.cache.set("content.hash", hash)
    item.status = "done"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = document.source === "browser"
      ? "HTML fingerprint recorded (in the browser)"
      : "HTML fingerprint recorded"
    const shareImageUrl = extractShareImageUrl(
      document.html,
      document.finalUrl || pageUrl(ctx),
    )
    item.details = {
      reason: document.source === "browser" ? "content_hash_browser" : "content_hash_ok",
      hash,
      contentLength: document.html.length,
      source: document.source,
      botWall: document.botWall?.kind ?? null,
      botWallResolved: document.botWall?.resolved ?? null,
      ...(shareImageUrl ? { shareImageUrl } : {}),
    }
    const requestedHost = hostOfUrl(pageUrl(ctx))
    if (requestedHost) Object.assign(item, withSubjectHost(item, requestedHost, hostOfUrl(document.finalUrl)))
  } catch (error) {
    item.status = "failed"
    item.issueCount = 1
    item.severity = "warning"
    item.summary = "HTML fingerprint not recorded"
    item.details = { reason: "content_hash_failed", error: error instanceof Error ? error.message : "Unknown error" }
  }
  results.push(item)
  return results
}
