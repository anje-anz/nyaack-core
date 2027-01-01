import { createCheckList } from "./progress"
import { normalizeDomain } from "./utils"
import { compilerUserAgent } from "../compiler-ua"
import { timeLimit } from "../scan-scope"
import type { IssueSeverity, ScanCheckResult, ScanRuntimeContext } from "../types"

const FIXED_RESOLVER = "https://cloudflare-dns.com/dns-query"

export type VantageSight = {
  ips: string[]
  fingerprint: string | null
}

export type VantageReason = "vantage_mismatch" | "vantage_same" | "vantage_unavailable"

export type VantageOutcome = {
  reason: VantageReason
  severity: IssueSeverity
  issueCount: number
  signalType: "informational"
  summary: string
  local: VantageSight | null
  remote: VantageSight | null
}

function addressSet(ips: string[]): string[] {
  return [...new Set(ips.map((ip) => ip.trim()).filter(Boolean))].sort()
}

function fingerprintKey(value: string | null): string | null {
  if (!value) return null
  const key = value.replace(/:/g, "").trim().toLowerCase()
  return key || null
}

export function assessHostVantage(input: {
  local: VantageSight | null
  remote: VantageSight | null
}): VantageOutcome {
  const quiet = {
    severity: "ok" as const,
    issueCount: 0,
    signalType: "informational" as const,
    local: input.local,
    remote: input.remote,
  }
  if (!input.local || !input.remote) {
    return {
      ...quiet,
      reason: "vantage_unavailable",
      summary: "The second network vantage is unavailable.",
    }
  }
  const localIps = addressSet(input.local.ips)
  const remoteIps = addressSet(input.remote.ips)
  const sameIps = localIps.length === remoteIps.length && localIps.every((ip, index) => ip === remoteIps[index])
  const localFingerprint = fingerprintKey(input.local.fingerprint)
  const remoteFingerprint = fingerprintKey(input.remote.fingerprint)
  const fingerprintsDiffer = Boolean(localFingerprint && remoteFingerprint && localFingerprint !== remoteFingerprint)
  if (!sameIps || fingerprintsDiffer) {
    return {
      ...quiet,
      reason: "vantage_mismatch",
      summary: "The two resolvers returned different A records.",
    }
  }
  return {
    ...quiet,
    reason: "vantage_same",
    summary: "Both vantages see the same addresses for this host.",
  }
}

export function parseDohAddresses(payload: unknown): string[] | null {
  if (!payload || typeof payload !== "object") return null
  const status = (payload as { Status?: unknown }).Status
  if (status !== 0 && status !== 3) return null
  if (status === 3) return []
  const answer = (payload as { Answer?: unknown }).Answer
  if (!Array.isArray(answer)) return []
  const ips = answer
    .filter((row): row is { type?: unknown; data?: unknown } => Boolean(row) && typeof row === "object")
    .filter((row) => row.type === 1 && typeof row.data === "string")
    .map((row) => (row.data as string).trim())
    .filter((ip) => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip))
  return [...new Set(ips)]
}

export async function lookupFixedAddresses(hostname: string): Promise<string[] | null> {
  const url = `${FIXED_RESOLVER}?name=${encodeURIComponent(hostname)}&type=A`
  const response = await fetch(url, {
    method: "GET",
    headers: { accept: "application/dns-json", "user-agent": compilerUserAgent() },
    signal: timeLimit(8_000),
  })
  if (!response.ok) return null
  return parseDohAddresses(await response.json())
}

function sightFromCache(cache: Map<string, unknown>, ipsKey: string, fingerprintKeyName: string): VantageSight | null {
  const ips = cache.get(ipsKey)
  if (!Array.isArray(ips)) return null
  const fingerprint = cache.get(fingerprintKeyName)
  return {
    ips: ips.filter((ip): ip is string => typeof ip === "string"),
    fingerprint: typeof fingerprint === "string" ? fingerprint : null,
  }
}

export async function runVantageCheck(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const results = createCheckList(ctx)
  const item = { ...base.host_vantage }
  const domain = normalizeDomain(ctx.domain)
  const local = sightFromCache(ctx.cache, "vantage.localIps", "vantage.localFingerprint")
  let remote: VantageSight | null = null
  try {
    const ips = await lookupFixedAddresses(domain)
    if (ips) remote = { ips, fingerprint: null }
  } catch {
    remote = null
  }
  const outcome = assessHostVantage({ local, remote })
  item.status = "done"
  item.issueCount = outcome.issueCount
  item.severity = outcome.severity
  item.summary = outcome.summary
  item.details = {
    reason: outcome.reason,
    signalType: outcome.signalType,
    queriedDomain: domain,
    vantage: {
      a: outcome.local,
      b: outcome.remote,
    },
  }
  results.push(item)
  return results
}
