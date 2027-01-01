import { resolve4, resolveCname } from "../dns"

import { createCheckList } from "./progress"
import { normalizeDomain } from "./utils"
import { lookupCtHosts } from "../ct-sources"
import { readLimitedText } from "../limited-text"
import { safeScanFetch } from "../security"
import {
  matchTakeoverEngine,
  matchTakeoverFingerprint,
  takeoverVerdict,
} from "../takeover"
import type { ScanCheckResult, ScanRuntimeContext } from "../types"
import { extractApexDomain } from "../validation"

const SAMPLE_LIMIT = 2048
const HOST_CAP = 16

async function probeHost(hostname: string): Promise<{
  hostname: string
  cname: string | null
  engine: string | null
  verdict: "confirmed" | "watch" | "clear"
  fingerprintHit: boolean
  targetNxdomain: boolean
  edge: boolean
}> {
  const cnames = await resolveCname(hostname).catch(() => [] as string[])
  const cname = cnames[0]?.replace(/\.$/, "") ?? null
  if (!cname) {
    return {
      hostname,
      cname: null,
      engine: null,
      verdict: "clear",
      fingerprintHit: false,
      targetNxdomain: false,
      edge: false,
    }
  }
  const engine = matchTakeoverEngine(cname)
  if (!engine) {
    return {
      hostname,
      cname,
      engine: null,
      verdict: "clear",
      fingerprintHit: false,
      targetNxdomain: false,
      edge: false,
    }
  }
  const targetIps = await resolve4(cname).catch((error: NodeJS.ErrnoException) => {
    if (error.code === "ENOTFOUND" || error.code === "ENODATA") return null
    return [] as string[]
  })
  const targetNxdomain = targetIps === null
  let fingerprintHit = false
  try {
    const response = await safeScanFetch(`https://${hostname}/`, { method: "GET" })
    const body = await readLimitedText(response, SAMPLE_LIMIT)
    fingerprintHit = matchTakeoverFingerprint(engine, body)
  } catch {
    fingerprintHit = false
  }
  const verdict = takeoverVerdict({ engine, fingerprintHit, targetNxdomain })
  return {
    hostname,
    cname,
    engine: engine.engine,
    verdict,
    fingerprintHit,
    targetNxdomain,
    edge: Boolean(engine.edge),
  }
}

export async function runTakeoverChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const results = createCheckList(ctx)
  const item = { ...base.security_subdomain_takeover }
  const domain = normalizeDomain(ctx.domain)
  const apex = extractApexDomain(domain)

  if (ctx.includeCt === false) {
    item.status = "done"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = "Takeover is not part of a guest scan"
    item.details = {
      reason: "takeover_skipped_tier",
      signalType: "informational",
      confidence: "low",
    }
    results.push(item)
    return results
  }

  try {
    let hosts = (ctx.cache.get("ct.hosts") as string[] | undefined) ?? []
    if (hosts.length === 0 && !ctx.cache.get("ct.asked")) {
      const lookup = await lookupCtHosts(ctx.cache, domain).catch(() => ({ hosts: [] as string[] }))
      hosts = lookup.hosts
    }
    const candidates = [...new Set([apex, domain, `www.${apex}`, ...hosts])].slice(0, HOST_CAP)
    const findings: Awaited<ReturnType<typeof probeHost>>[] = []
    for (const hostname of candidates) {
      try {
        const probed = await probeHost(hostname)
        if (probed.verdict !== "clear") findings.push(probed)
      } catch {
        // keep remaining hosts
      }
    }
    const confirmed = findings.filter((entry) => entry.verdict === "confirmed")
    const watch = findings.filter((entry) => entry.verdict === "watch")
    item.status = "done"
    item.issueCount = findings.length
    item.severity = confirmed.length > 0 ? "critical" : watch.length > 0 ? "warning" : "ok"
    item.summary =
      confirmed.length > 0
        ? `Possible subdomain takeover: ${confirmed.map((entry) => entry.hostname).join(", ")}`
        : watch.length > 0
          ? `Dangling CNAME to check: ${watch.map((entry) => entry.hostname).join(", ")}`
          : "No known dangling CNAME"
    item.details = {
      reason:
        confirmed.length > 0
          ? "takeover_confirmed"
          : watch.length > 0
            ? "takeover_watch"
            : "takeover_clear",
      signalType: confirmed.length > 0 ? "confirmed_risk" : watch.length > 0 ? "suspicious_signal" : "informational",
      confidence: confirmed.length > 0 ? "high" : "medium",
      probedCount: candidates.length,
      findings,
    }
  } catch (error) {
    item.status = "failed"
    item.issueCount = 1
    item.severity = "warning"
    item.summary = "Takeover check unavailable"
    item.details = {
      reason: "takeover_lookup_failed",
      signalType: "technical_failure",
      error: error instanceof Error ? error.message : "Unknown error",
    }
  }
  results.push(item)
  return results
}
