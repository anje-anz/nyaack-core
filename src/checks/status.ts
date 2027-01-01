import type { ScanCheckResult, ScanRuntimeContext } from "../types"
import { createCheckList } from "./progress"
import { pageUrl } from "./utils"
import { botWallProviderLabel } from "../bot-wall"
import { ensureCachedHomepage, getCachedHomepage, hostOfUrl, withSubjectHost } from "../http-cache"
import { safeScanFetch } from "../security"

export async function runStatusChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const results = createCheckList(ctx)
  const item = { ...base.status_code }
  const responseTimeItem = { ...base.status_response_time }
  try {
    const cached = getCachedHomepage(ctx)
    const document = cached.headers || cached.status !== null
      ? cached
      : await ensureCachedHomepage(ctx, pageUrl(ctx), "status_code")
    const status = document.status
    if (status === null) {
      throw new Error("Status unavailable")
    }
    const wall = document.botWall
    const durationMs = document.fetchDurationMs ?? 0
    item.status = "done"
    if (wall) {
      item.issueCount = 0
      item.severity = "ok"
      item.summary = wall.resolved
        ? `Status ${status} (${botWallProviderLabel(wall.kind)} wall passed)`
        : `Status ${status} (${botWallProviderLabel(wall.kind)} wall)`
      item.details = {
        status,
        reason: wall.resolved ? "bot_wall_resolved" : "bot_wall_unresolved",
        signalType: "informational",
        botWall: wall.kind,
        botWallResolved: wall.resolved,
        htmlSource: document.source,
      }
    } else {
      item.issueCount = status >= 500 ? 1 : 0
      item.severity = status >= 500 ? "critical" : status >= 400 ? "warning" : "ok"
      item.summary = `Status code: ${status}`
      item.details = {
        status,
        reason: status >= 500 ? "http_status_server_error" : status >= 400 ? "http_status_client_error" : "http_status_ok",
      }
    }
    ctx.cache.set("status.code", status)

    responseTimeItem.status = "done"
    responseTimeItem.issueCount = durationMs > 2500 ? 1 : 0
    responseTimeItem.severity = durationMs > 4000 ? "critical" : durationMs > 2500 ? "warning" : "ok"
    responseTimeItem.summary = `Response time: ${durationMs}ms`
    responseTimeItem.details = {
      durationMs,
      reason: durationMs > 4000 ? "http_response_slow" : durationMs > 2500 ? "http_response_elevated" : "http_response_ok",
    }
    const requestedHost = hostOfUrl(pageUrl(ctx))
    const readHost = hostOfUrl(document.finalUrl)
    if (requestedHost) {
      Object.assign(item, withSubjectHost(item, requestedHost, readHost))
      Object.assign(responseTimeItem, withSubjectHost(responseTimeItem, requestedHost, readHost))
    }
  } catch {
    try {
      const startedAt = performance.now()
      const response = await safeScanFetch(pageUrl(ctx), { method: "GET" })
      const durationMs = Math.round(performance.now() - startedAt)
      await response.body?.cancel().catch(() => undefined)
      const status = response.status
      item.status = "done"
      item.issueCount = status >= 500 ? 1 : 0
      item.severity = status >= 500 ? "critical" : status >= 400 ? "warning" : "ok"
      item.summary = `Status code: ${status}`
      item.details = {
        status,
        reason: status >= 500 ? "http_status_server_error" : status >= 400 ? "http_status_client_error" : "http_status_ok",
      }
      ctx.cache.set("status.code", status)
      responseTimeItem.status = "done"
      responseTimeItem.issueCount = durationMs > 2500 ? 1 : 0
      responseTimeItem.severity = durationMs > 4000 ? "critical" : durationMs > 2500 ? "warning" : "ok"
      responseTimeItem.summary = `Response time: ${durationMs}ms`
      responseTimeItem.details = {
        durationMs,
        reason: durationMs > 4000 ? "http_response_slow" : durationMs > 2500 ? "http_response_elevated" : "http_response_ok",
      }
      const requestedHost = hostOfUrl(pageUrl(ctx))
      const readHost = hostOfUrl(response.url)
      if (requestedHost) {
        Object.assign(item, withSubjectHost(item, requestedHost, readHost))
        Object.assign(responseTimeItem, withSubjectHost(responseTimeItem, requestedHost, readHost))
      }
    } catch (fallbackError) {
      item.status = "failed"
      item.issueCount = 1
      item.severity = "critical"
      item.summary = "Site not reachable"
      item.details = {
        reason: "http_status_unreachable",
        error: fallbackError instanceof Error ? fallbackError.message : "Unknown error",
      }

      responseTimeItem.status = "failed"
      responseTimeItem.issueCount = 1
      responseTimeItem.severity = "warning"
      responseTimeItem.summary = "Response time unavailable"
      responseTimeItem.details = {
        reason: "http_response_unavailable",
        error: fallbackError instanceof Error ? fallbackError.message : "Unknown error",
      }
    }
  }
  results.push(item)
  results.push(responseTimeItem)
  return results
}
