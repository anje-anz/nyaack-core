import { createCheckList } from "./progress"
import { originUrl, pageUrl } from "./utils"
import { isBotWallResponse } from "../bot-wall"
import { readLimitedText } from "../limited-text"
import { assertSafeScanUrl, safeScanFetch } from "../security"
import type { ScanCheckResult, ScanRuntimeContext } from "../types"

const MANIFEST_PATHS = ["/manifest.webmanifest", "/manifest.json"]
const MANIFEST_BODY_LIMIT = 16_000
const PLAYWRIGHT_CACHE_PREFIX = "runtime:playwright"

function looksLikeManifest(body: string): boolean {
  const text = body.trim()
  if (!text || text.startsWith("<")) return false
  try {
    const parsed = JSON.parse(text) as Record<string, unknown>
    return typeof parsed.name === "string" || typeof parsed.short_name === "string" || Array.isArray(parsed.icons)
  } catch {
    return /"name"\s*:|"short_name"\s*:|"start_url"\s*:/.test(text)
  }
}

/** Null: the site answered and has none. A refusal or a wall says nothing about the manifest, so it throws. */
async function probeManifest(origin: string): Promise<{ url: string; present: boolean } | null> {
  let unread: string | null = null
  for (const path of MANIFEST_PATHS) {
    const url = new URL(path, origin).toString()
    try {
      await assertSafeScanUrl(url)
      const response = await safeScanFetch(url, {
        method: "GET",
        headers: { accept: "application/manifest+json,application/json;q=0.9,*/*;q=0.8" },
        sameOriginOnly: true,
      })
      if (response.status < 200 || response.status >= 400) {
        await response.body?.cancel().catch(() => undefined)
        if (response.status !== 404 && response.status !== 410) unread = `status ${response.status}`
        continue
      }
      const body = await readLimitedText(response, MANIFEST_BODY_LIMIT)
      if (looksLikeManifest(body)) return { url, present: true }
      if (isBotWallResponse(response, body)) unread = "bot wall"
    } catch (error) {
      unread = error instanceof Error ? error.message : "unknown"
    }
  }
  if (unread) throw new Error(unread)
  return null
}

function serviceWorkerFromCache(ctx: ScanRuntimeContext): { probed: boolean; registrationCount: number } {
  const cached = ctx.cache.get(`${PLAYWRIGHT_CACHE_PREFIX}:${pageUrl(ctx)}`)
  if (!cached || typeof cached !== "object") return { probed: false, registrationCount: 0 }
  const profiles = (cached as { profiles?: Array<{ serviceWorkerRegistrationCount?: number }> }).profiles
  const human = profiles?.find((profile) => typeof profile.serviceWorkerRegistrationCount === "number")
  if (!human) return { probed: false, registrationCount: 0 }
  return { probed: true, registrationCount: human.serviceWorkerRegistrationCount ?? 0 }
}

export async function runPwaChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const results = createCheckList(ctx)
  const item = { ...base.content_web_manifest }
  try {
    const origin = originUrl(ctx)
    const manifest = await probeManifest(origin)
    const sw = serviceWorkerFromCache(ctx)
    item.status = "done"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = manifest?.present
      ? "Web manifest present (hygiene, not malware)"
      : "No web manifest (hygiene, not malware)"
    item.details = {
      reason: manifest?.present ? "pwa_manifest_present" : "pwa_manifest_absent",
      signalType: "informational",
      manifestUrl: manifest?.url ?? null,
      serviceWorkerProbed: sw.probed,
      serviceWorkerRegistrations: sw.probed ? sw.registrationCount : null,
      serviceWorkerReason: sw.probed
        ? (sw.registrationCount > 0 ? "pwa_sw_present" : "pwa_sw_absent")
        : "pwa_sw_not_probed",
    }
  } catch (error) {
    item.status = "failed"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = "Web manifest not read"
    item.details = {
      reason: "pwa_manifest_unavailable",
      signalType: "technical_failure",
      error: error instanceof Error ? error.message : "Unknown error",
    }
  }
  results.push(item)
  return results
}
