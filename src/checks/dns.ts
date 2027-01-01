import { resolve4, resolve6, resolveNs } from "../dns"

import { dnsHistoryPatch } from "../account-history"
import type { DnsFamily, DnsSnapshot, ScanCheckResult, ScanRuntimeContext } from "../types"
import { createCheckList } from "./progress"
import { normalizeDomain } from "./utils"
import { extractApexDomain, isSubdomain } from "../validation"

export function detectDnsProvider(nsRecords: string[]): string {
  const joined = nsRecords.join(" ").toLowerCase()
  if (joined.includes("cloudflare")) return "Cloudflare"
  if (joined.includes("awsdns")) return "AWS Route53"
  if (joined.includes("googledomains") || joined.includes("google")) return "Google DNS"
  if (joined.includes("namecheap")) return "Namecheap"
  if (joined.includes("bunny")) return "Bunny DNS"
  return "Unknown"
}

type DnsAnswer = { records: string[]; error: string | null }

/** "No such name" and "no such record" are answers. A timeout or a refusal is not. */
async function askDns(query: Promise<string[]>): Promise<DnsAnswer> {
  try {
    return { records: await query, error: null }
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | null)?.code ?? (error instanceof Error ? error.message : "Unknown error")
    return { records: [], error: code === "ENODATA" || code === "ENOTFOUND" ? null : code }
  }
}

export async function runDnsChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const domain = normalizeDomain(ctx.domain)
  const apexDomain = extractApexDomain(domain)
  const results = createCheckList(ctx)
  let aRecords: string[] = []
  let aaaaRecords: string[] = []
  let ipRecords: string[] = []
  let nsRecords: string[] = []
  let nsLookupSource = domain
  const unread: DnsFamily[] = []

  {
    const item = { ...base.dns_a_record }
    const [v4, v6] = await Promise.all([askDns(resolve4(domain)), askDns(resolve6(domain))])
    aRecords = v4.records
    aaaaRecords = v6.records
    ipRecords = [...aRecords, ...aaaaRecords]
    if (v4.error) unread.push("a")
    if (v6.error) unread.push("aaaa")
    const unreadIp = [...unread]
    ctx.cache.set("vantage.localIps", aRecords)
    ctx.cache.set("vantage.localIpv6", aaaaRecords)
    if (ipRecords.length === 0 && unreadIp.length > 0) {
      item.status = "failed"
      item.issueCount = 1
      item.severity = "critical"
      item.summary = "DNS did not answer"
      item.details = {
        reason: "dns_a_failed",
        signalType: "technical_failure",
        error: v4.error ?? v6.error ?? undefined,
        unread: unreadIp,
      }
    } else {
      item.status = "done"
      item.issueCount = ipRecords.length ? 0 : 1
      item.severity = ipRecords.length ? "ok" : "critical"
      item.summary = ipRecords.length
        ? `Addresses: ${ipRecords.slice(0, 2).join(", ")}`
        : "No A or AAAA address"
      item.details = {
        ipRecords,
        aRecords,
        aaaaRecords,
        ...(unreadIp.length > 0 ? { unread: unreadIp } : {}),
        reason: ipRecords.length ? "dns_address_present" : "dns_address_missing",
        signalType: ipRecords.length ? "informational" : "confirmed_risk",
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.dns_nameserver }
    const own = await askDns(resolveNs(domain))
    let nsError = own.error
    nsRecords = own.records
    if (nsRecords.length === 0 && apexDomain !== domain) {
      const apex = await askDns(resolveNs(apexDomain))
      nsRecords = apex.records
      nsLookupSource = apexDomain
      // The apex list still names the provider, but it cannot stand in for a name that did not answer.
      nsError = own.error ?? apex.error
    }
    if (nsError) unread.push("ns")
    if (nsRecords.length === 0 && nsError) {
      item.status = "failed"
      item.issueCount = 1
      item.severity = "warning"
      item.summary = "Nameservers not read"
      item.details = {
        reason: "dns_ns_failed",
        signalType: "technical_failure",
        error: nsError,
        unread: true,
        queriedDomain: domain,
        ...(apexDomain !== domain ? { fallbackDomain: apexDomain } : {}),
      }
      results.push(item)
    } else {
      item.status = "done"
      item.issueCount = nsRecords.length ? 0 : 1
      item.severity = nsRecords.length ? "ok" : "warning"
      item.summary = nsRecords.length
        ? `${nsRecords.length} nameservers found`
        : "No nameserver found"
      item.details = {
        reason: nsRecords.length ? "dns_ns_present" : "dns_ns_missing",
        nsRecords,
        ...(nsError ? { unread: true } : {}),
        queriedDomain: nsLookupSource,
        fallbackUsed: nsLookupSource !== domain,
      }
      results.push(item)
    }
  }

  {
    const item = {
      ...base.dns_history_compare,
      ...dnsHistoryPatch(
        { ip: ipRecords, ns: nsRecords, unread },
        (ctx.cache.get("dns.previousSnapshot") as DnsSnapshot | undefined) ?? null
      ),
    }
    results.push(item)
  }

  {
    const item = { ...base.dns_provider }
    const provider = nsRecords.length > 0 ? detectDnsProvider(nsRecords) : "Unknown"
    item.status = "done"
    if (!nsRecords.length && isSubdomain(domain)) {
      item.issueCount = 0
      item.severity = "ok"
      item.summary = "DNS provider cannot be told from a subdomain"
      item.details = {
        reason: "dns_provider_subdomain",
        provider: "N/A",
        queriedDomain: nsLookupSource,
        note: "The apex domain has to be asked to tell.",
      }
    } else {
      item.issueCount = provider === "Unknown" ? 1 : 0
      item.severity = provider === "Unknown" ? "warning" : "ok"
      item.summary = `DNS provider: ${provider}`
      item.details = {
        reason: provider === "Unknown" ? "dns_provider_unknown" : "dns_provider_named",
        provider,
        nsRecords,
        queriedDomain: nsLookupSource,
      }
    }
    results.push(item)
  }

  return results
}
