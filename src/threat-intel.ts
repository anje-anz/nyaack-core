import { z } from "zod"

import { timeLimit } from "./scan-scope"
import { services } from "./services"
import type { ScanRuntimeContext } from "./types"
const WEB_RISK_THREAT_TYPES = [
  "MALWARE",
  "SOCIAL_ENGINEERING",
  "UNWANTED_SOFTWARE",
] as const

const WEB_RISK_CACHE_TTL_MS = 10 * 60 * 1000
const WEB_RISK_TIMEOUT_MS = 10_000
const OPENPHISH_CACHE_TTL_MS = 5 * 60 * 1000

const webRiskResponseSchema = z.object({
  threat: z.object({
    threatTypes: z.array(z.string()).optional(),
    expireTime: z.string().optional(),
  }).optional(),
})

function nowIso(): string {
  return new Date().toISOString()
}

function normalizeThreatUrl(input: string): string | null {
  try {
    const parsed = new URL(input)
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null
    parsed.hash = ""
    const pathname = parsed.pathname.length > 1 ? parsed.pathname.replace(/\/+$/, "") : parsed.pathname
    const normalizedPath = pathname || "/"
    const query = parsed.search ? parsed.search : ""
    return `${parsed.protocol}//${parsed.hostname.toLowerCase()}${normalizedPath}${query}`
  } catch {
    return null
  }
}

type CachedThreat<T> = {
  value: T
  expiresAt: number
}

function getCached<T>(ctx: ScanRuntimeContext, key: string): T | null {
  const raw = ctx.cache.get(key)
  if (!raw || typeof raw !== "object") return null
  const cached = raw as CachedThreat<T>
  if (typeof cached.expiresAt !== "number" || cached.expiresAt < Date.now()) return null
  return cached.value
}

function setCached<T>(ctx: ScanRuntimeContext, key: string, value: T, ttlMs: number) {
  const payload: CachedThreat<T> = {
    value,
    expiresAt: Date.now() + ttlMs,
  }
  ctx.cache.set(key, payload)
}

export async function checkGoogleWebRisk(
  ctx: ScanRuntimeContext,
  uri: string,
  apiKey: string
): Promise<{
  matchedThreatTypes: string[]
  expireTime: string | null
  provenance: {
    provider: string
    source: string
    checkedAt: string
    cacheTtlSeconds: number
  }
}> {
  const cacheKey = `threat-intel:web-risk:${uri}`
  const cached = getCached<{ matchedThreatTypes: string[]; expireTime: string | null }>(ctx, cacheKey)
  if (cached) {
    return {
      ...cached,
      provenance: {
        provider: "google_web_risk",
        source: "cache",
        checkedAt: nowIso(),
        cacheTtlSeconds: Math.floor(WEB_RISK_CACHE_TTL_MS / 1000),
      },
    }
  }

  const params = new URLSearchParams()
  params.set("key", apiKey)
  params.set("uri", uri)
  WEB_RISK_THREAT_TYPES.forEach((threat) => params.append("threatTypes", threat))
  const response = await fetch(`https://webrisk.googleapis.com/v1/uris:search?${params.toString()}`, {
    method: "GET",
    headers: {
      accept: "application/json",
    },
    signal: timeLimit(WEB_RISK_TIMEOUT_MS),
  })
  if (!response.ok) {
    throw new Error(`webrisk_http_${response.status}`)
  }
  const parsed = webRiskResponseSchema.safeParse(await response.json())
  if (!parsed.success) {
    throw new Error("webrisk_parse_failed")
  }

  const value = {
    matchedThreatTypes: parsed.data.threat?.threatTypes ?? [],
    expireTime: parsed.data.threat?.expireTime ?? null,
  }
  setCached(ctx, cacheKey, value, WEB_RISK_CACHE_TTL_MS)
  return {
    ...value,
    provenance: {
      provider: "google_web_risk",
      source: "remote_api",
      checkedAt: nowIso(),
      cacheTtlSeconds: Math.floor(WEB_RISK_CACHE_TTL_MS / 1000),
    },
  }
}

export async function checkOpenPhish(
  ctx: ScanRuntimeContext,
  uri: string,
  feedUrl: string
): Promise<{
  matchType: "exact_url" | "host_only" | "none"
  matchedEntry: string | null
  provenance: {
    provider: string
    source: string
    checkedAt: string
    cacheTtlSeconds: number
  }
}> {
  const selectedFeedUrl = feedUrl.trim()
  const feedCacheKey = `threat-intel:openphish-feed:${selectedFeedUrl}`
  let feed = getCached<string[]>(ctx, feedCacheKey)
  let source: "cache" | "remote_feed" = "cache"
  if (!feed) {
    source = "remote_feed"
    const response = await fetch(selectedFeedUrl, {
      method: "GET",
      signal: timeLimit(10_000),
      headers: {
        accept: "text/plain",
      },
    })
    if (!response.ok) {
      throw new Error(`openphish_http_${response.status}`)
    }
    feed = (await response.text())
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && !line.startsWith("#"))
    setCached(ctx, feedCacheKey, feed, OPENPHISH_CACHE_TTL_MS)
  }

  const normalizedBaseUrl = normalizeThreatUrl(uri)
  const normalizedWithoutQuery = normalizedBaseUrl?.split("?")[0] ?? null
  const baseHost = new URL(uri).hostname.toLowerCase()
  let exactMatch: string | null = null
  let hostMatch: string | null = null

  for (const rawEntry of feed ?? []) {
    const normalizedEntry = normalizeThreatUrl(rawEntry)
    if (!normalizedEntry) continue
    const entryWithoutQuery = normalizedEntry.split("?")[0]
    const entryHost = new URL(normalizedEntry).hostname.toLowerCase()
    if (
      normalizedBaseUrl
      && (
        normalizedEntry === normalizedBaseUrl
        || entryWithoutQuery === normalizedWithoutQuery
      )
    ) {
      exactMatch = rawEntry
      break
    }
    if (!hostMatch && entryHost === baseHost) {
      hostMatch = rawEntry
    }
  }

  return {
    matchType: exactMatch ? "exact_url" : hostMatch ? "host_only" : "none",
    matchedEntry: exactMatch ?? hostMatch,
    provenance: {
      provider: "openphish_feed",
      source,
      checkedAt: nowIso(),
      cacheTtlSeconds: Math.floor(OPENPHISH_CACHE_TTL_MS / 1000),
    },
  }
}

export type ThreatIntelNormalizedSignal = {
  provider: "google_web_risk" | "openphish_feed"
  signal: "clean" | "watch" | "confirmed"
  confidence: "low" | "medium" | "high"
  evidence: Array<Record<string, unknown>>
  provenance: {
    provider: string
    source: string
    checkedAt: string
    cacheTtlSeconds: number
  }
}

type ThreatIntelProvider = {
  id: ThreatIntelNormalizedSignal["provider"]
  run: (ctx: ScanRuntimeContext, uri: string) => Promise<ThreatIntelNormalizedSignal>
}

function webRiskConfidence(threatTypes: string[]): "medium" | "high" {
  return threatTypes.length >= 2 ? "high" : "medium"
}

function openPhishConfidence(matchType: "exact_url" | "host_only" | "none"): "low" | "medium" | "high" {
  if (matchType === "exact_url") return "high"
  if (matchType === "host_only") return "medium"
  return "low"
}

function getThreatIntelProviders(includeWebRisk: boolean): ThreatIntelProvider[] {
  const providers: ThreatIntelProvider[] = []
  if (includeWebRisk) {
    providers.push({
      id: "google_web_risk",
      run: async (ctx, uri) => {
        const apiKey = (services().googleWebRiskKey ?? "").trim()
        if (!apiKey) {
          return {
            provider: "google_web_risk",
            signal: "clean",
            confidence: "low",
            evidence: [{
              kind: "provider_unavailable",
              value: "web_risk_not_configured",
              source: "google_web_risk",
            }],
            provenance: {
              provider: "google_web_risk",
              source: "not_configured",
              checkedAt: nowIso(),
              cacheTtlSeconds: Math.floor(WEB_RISK_CACHE_TTL_MS / 1000),
            },
          }
        }
        const lookup = await checkGoogleWebRisk(ctx, uri, apiKey)
        const hasThreat = lookup.matchedThreatTypes.length > 0
        return {
          provider: "google_web_risk",
          signal: hasThreat ? "confirmed" : "clean",
          confidence: hasThreat ? webRiskConfidence(lookup.matchedThreatTypes) : "low",
          evidence: lookup.matchedThreatTypes.map((threatType) => ({
            kind: "threat_type",
            value: threatType,
            source: "google_web_risk",
          })),
          provenance: lookup.provenance,
        }
      },
    })
  }
  providers.push({
      id: "openphish_feed",
      run: async (ctx, uri) => {
        const feedUrl = services().openPhishFeedUrl
        if (!feedUrl) {
          return {
            provider: "openphish_feed",
            signal: "clean",
            confidence: "low",
            evidence: [{ kind: "provider_unavailable", value: "openphish_not_configured", source: "openphish_feed" }],
            provenance: {
              provider: "openphish_feed",
              source: "not_configured",
              checkedAt: nowIso(),
              cacheTtlSeconds: Math.floor(OPENPHISH_CACHE_TTL_MS / 1000),
            },
          }
        }
        const lookup = await checkOpenPhish(ctx, uri, feedUrl)
        return {
          provider: "openphish_feed",
          signal:
            lookup.matchType === "exact_url"
              ? "confirmed"
              : lookup.matchType === "host_only"
                ? "watch"
                : "clean",
          confidence: openPhishConfidence(lookup.matchType),
          evidence: lookup.matchedEntry
            ? [{ kind: "feed_entry", value: lookup.matchedEntry, source: "openphish_feed" }]
            : [],
          provenance: lookup.provenance,
        }
      },
  })
  return providers
}

export function reduceThreatIntelSignals(
  signals: ThreatIntelNormalizedSignal[]
): {
  decision: "clean" | "watch" | "confirmed"
  confidence: "low" | "medium" | "high"
} {
  const confirmedSignals = signals.filter((signal) => signal.signal === "confirmed")
  const watchSignals = signals.filter((signal) => signal.signal === "watch")
  if (confirmedSignals.length >= 2) return { decision: "confirmed", confidence: "high" }
  if (confirmedSignals.length === 1 && watchSignals.length >= 1) return { decision: "confirmed", confidence: "high" }
  if (confirmedSignals.length === 1) return { decision: "watch", confidence: "high" }
  if (watchSignals.length >= 2) return { decision: "watch", confidence: "medium" }
  if (watchSignals.length === 1) return { decision: "watch", confidence: watchSignals[0].confidence }
  return { decision: "clean", confidence: "low" }
}

export async function aggregateThreatIntel(
  ctx: ScanRuntimeContext,
  uri: string
): Promise<{
  decision: "clean" | "watch" | "confirmed"
  confidence: "low" | "medium" | "high"
  signals: ThreatIntelNormalizedSignal[]
  evidence: Array<Record<string, unknown>>
  provenance: Array<ThreatIntelNormalizedSignal["provenance"]>
}> {
  const includeWebRisk = ctx.includeWebRisk !== false
  const providers = getThreatIntelProviders(includeWebRisk)
  const settled = await Promise.allSettled(providers.map((provider) => provider.run(ctx, uri)))
  const signals: ThreatIntelNormalizedSignal[] = settled.flatMap((entry) =>
    entry.status === "fulfilled" ? [entry.value] : []
  )
  const failedProviders: ThreatIntelNormalizedSignal[] = settled.flatMap((entry, index) =>
    entry.status === "rejected"
      ? [{
          provider: providers[index].id,
          signal: "watch",
          confidence: "low",
          evidence: [{
            kind: "provider_error",
            value: entry.reason instanceof Error ? entry.reason.message : "unknown_error",
            source: providers[index].id,
          }],
          provenance: {
            provider: providers[index].id,
            source: "provider_error",
            checkedAt: nowIso(),
            cacheTtlSeconds: 0,
          },
        }]
      : []
  )
  const mergedSignals = [...signals, ...failedProviders]
  const usableSignals = mergedSignals.filter(
    (signal) => signal.provenance.source !== "provider_error" && signal.provenance.source !== "not_configured"
  )
  const reduced = reduceThreatIntelSignals(usableSignals.length > 0 ? usableSignals : mergedSignals)

  return {
    decision: reduced.decision,
    confidence: reduced.confidence,
    signals: mergedSignals,
    evidence: mergedSignals.flatMap((signal) => signal.evidence),
    provenance: mergedSignals.map((signal) => signal.provenance),
  }
}
