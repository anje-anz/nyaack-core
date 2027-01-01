import { ctHostSummary } from "../account-history"
import { compareCertWatch } from "./ct-watch"
import { createCheckList } from "./progress"
import { scanSignal } from "../scan-scope"
import { CT_INDEX_PROVIDER, freshHosts, hostBaseline, type PreviousCt, type ServedCert } from "../ct-history"
import { lookupCtCerts, lookupCtHosts } from "../ct-sources"
import { normalizeDomain } from "./utils"
import type { ScanCheckResult, ScanRuntimeContext } from "../types"

const SERVED_WAIT_MS = 10_000

/** The certificate check runs beside this one. Its answer is only needed when both CT sources failed. */
async function servedCert(ctx: ScanRuntimeContext): Promise<ServedCert | null> {
  const until = Date.now() + SERVED_WAIT_MS
  while (!ctx.cache.has("ssl.served") && Date.now() < until) {
    scanSignal()?.throwIfAborted()
    await new Promise((resolve) => setTimeout(resolve, 250))
  }
  return (ctx.cache.get("ssl.served") as ServedCert | null | undefined) ?? null
}

export async function runCtChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const results = createCheckList(ctx)
  const item = { ...base.dns_ct_subdomains }
  const watch = { ...base.dns_ct_watch }
  const domain = normalizeDomain(ctx.domain)
  const previous = (ctx.cache.get("ct.previous") as PreviousCt | undefined) ?? {}

  const fillWatch = (facts: Parameters<typeof compareCertWatch>[0], error?: string) => {
    const { outcome, details } = compareCertWatch(facts, previous.watch)
    watch.status = "done"
    watch.issueCount = outcome.issueCount
    watch.severity = outcome.severity
    watch.summary = outcome.summary
    watch.details = {
      reason: outcome.reason,
      signalType: outcome.signalType,
      queriedDomain: domain,
      ...details,
      ...(error ? { error } : {}),
    }
    results.push(watch)
  }
  const unread = { certIds: null, certIssuedAt: {}, provider: null, readAt: null }

  if (ctx.includeCt === false) {
    item.status = "done"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = "Certificate Transparency is not part of a guest scan"
    item.details = {
      reason: "ct_skipped_tier",
      signalType: "informational",
      confidence: "low",
    }
    results.push(item)
    fillWatch({ ...unread, served: null })
    return results
  }

  ctx.cache.set("ct.asked", true)
  const certWork = lookupCtCerts(ctx.cache, domain)
  const hostWork = lookupCtHosts(ctx.cache, domain)
  hostWork.catch(() => undefined)

  try {
    const certs = await certWork
    fillWatch({ ...certs, readAt: new Date().toISOString(), served: null })
  } catch (error) {
    fillWatch({ ...unread, served: await servedCert(ctx) }, error instanceof Error ? error.message : "ct_failed")
  }

  const baseline = hostBaseline(previous.subdomains)
  try {
    const lookup = await hostWork
    ctx.cache.set("ct.hosts", lookup.hosts)
    const newVsLastScan = freshHosts(
      { hosts: lookup.hostsSeenList, provider: lookup.provider, since: lookup.hostSince },
      baseline
    )
    item.status = "done"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = ctHostSummary(lookup.hosts.length, newVsLastScan)
    item.details = {
      reason: lookup.recentSince
        ? "ct_hosts_recent"
        : lookup.wildcardFailed
        ? lookup.hosts.length
          ? "ct_hosts_apex_only"
          : "ct_hosts_empty"
        : lookup.hosts.length
          ? "ct_hosts_sampled"
          : "ct_hosts_empty",
      signalType: "informational",
      queriedDomain: lookup.queried,
      query: lookup.query,
      hostCount: lookup.hosts.length,
      hostsSeen: lookup.hostsSeen,
      hosts: lookup.hosts,
      hostsSeenList: lookup.hostsSeenList,
      hostSince: lookup.hostSince,
      wildcardFailed: lookup.wildcardFailed,
      newVsLastScan,
      source: lookup.source,
      provider: lookup.provider,
      readAt: new Date().toISOString(),
      ...(lookup.provider === CT_INDEX_PROVIDER && lookup.fullReadAt ? { fullReadAt: lookup.fullReadAt } : {}),
      ...(lookup.recentSince ? { recentOnly: true, recentSince: lookup.recentSince } : {}),
      ...((lookup.wildcardFailed || lookup.recentSince) && baseline ? { baseline } : {}),
    }
  } catch (error) {
    item.status = "failed"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = "Certificate Transparency unavailable"
    item.details = {
      reason: "ct_lookup_failed",
      signalType: "technical_failure",
      error: error instanceof Error ? error.message : "Unknown error",
      ...(baseline ? { baseline } : {}),
    }
  }
  results.push(item)
  return results
}
