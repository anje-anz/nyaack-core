import { compileAreaScore } from "./area-scores"
import { certFacts, compareCertWatch } from "./checks/ct-watch"
import { freshHosts, hostBaseline, isPartialHosts, type PreviousCt } from "./ct-history"
import { buildDecisionTrace } from "./decision-trace"
import type { DnsFamily, DnsReading, DnsSnapshot, ScanCheckResult, ScanResult } from "./types"

export type AccountHistory = {
  previousDns: DnsSnapshot | null
  previousCt: PreviousCt
}

function stringList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : []
}

function normalizeRecordSet(values: string[]): string[] {
  return [...new Set(values.map((value) => value.trim().toLowerCase()))].sort()
}

function diffRecordSet(previous: string[], current: string[]) {
  const prevSet = new Set(previous)
  const currSet = new Set(current)
  return {
    added: current.filter((value) => !prevSet.has(value)),
    removed: previous.filter((value) => !currSet.has(value)),
  }
}

const DNS_FAMILIES: DnsFamily[] = ["a", "aaaa", "ns"]

function isIpv6(value: string): boolean {
  return value.includes(":")
}

/** What was not read keeps its last known value, so it is neither a change nor a new baseline. */
function carryUnread(current: DnsReading, previous: DnsSnapshot): DnsSnapshot {
  const keep = (family: DnsFamily) => current.unread.includes(family)
  const v4 = (keep("a") ? previous : current).ip.filter((value) => !isIpv6(value))
  const v6 = (keep("aaaa") ? previous : current).ip.filter(isIpv6)
  return { ip: [...v4, ...v6], ns: (keep("ns") ? previous : current).ns }
}

export function dnsHistoryPatch(reading: DnsReading, previous: DnsSnapshot | null): Pick<
  ScanCheckResult,
  "status" | "issueCount" | "severity" | "summary" | "details"
> {
  if (!previous) {
    return {
      status: "done",
      issueCount: 0,
      severity: "ok",
      summary: "No earlier reading to compare",
      details: { reason: "dns_history_first", baselineCreated: reading.unread.length === 0 },
    }
  }
  if (DNS_FAMILIES.every((family) => reading.unread.includes(family))) {
    return {
      status: "done",
      issueCount: 0,
      severity: "ok",
      summary: "DNS not compared: the resolver did not answer",
      details: { reason: "dns_history_unavailable", signalType: "informational", unread: reading.unread },
    }
  }
  const current = carryUnread(reading, previous)
  const previousIp = normalizeRecordSet(previous.ip)
  const currentIp = normalizeRecordSet(current.ip)
  const previousNs = normalizeRecordSet(previous.ns)
  const currentNs = normalizeRecordSet(current.ns)
  const ipDiff = diffRecordSet(previousIp, currentIp)
  const nsDiff = diffRecordSet(previousNs, currentNs)
  const changes = Number(ipDiff.added.length + ipDiff.removed.length > 0) + Number(nsDiff.added.length + nsDiff.removed.length > 0)
  return {
    status: "done",
    issueCount: changes,
    severity: changes === 0 ? "ok" : "warning",
    summary: changes === 0 ? "No change since the last reading" : "IP or nameservers changed since the last reading",
    details: {
      reason: changes === 0 ? "dns_history_stable" : "dns_history_changed",
      ...(reading.unread.length > 0 ? { unread: reading.unread } : {}),
      previous: { ip: previousIp, ns: previousNs },
      current: { ip: currentIp, ns: currentNs },
      diff: {
        ipAdded: ipDiff.added,
        ipRemoved: ipDiff.removed,
        nsAdded: nsDiff.added,
        nsRemoved: nsDiff.removed,
      },
    },
  }
}

export function ctHostSummary(hostCount: number, newVsLastScan: string[]): string {
  if (hostCount === 0) return "No hostname in the sampled CT logs"
  if (newVsLastScan.length > 0) {
    return `CT logs: ${hostCount} hostnames, ${newVsLastScan.length} new since the last scan`
  }
  return `CT logs: ${hostCount} hostnames (cap 50)`
}

function currentDns(checks: ScanCheckResult[]): DnsReading {
  const address = checks.find((check) => check.id === "dns_a_record")?.details
  const nameserver = checks.find((check) => check.id === "dns_nameserver")?.details
  const unread: DnsFamily[] = []
  // A check that failed or was not run has no list at all.
  if (!Array.isArray(address?.ipRecords)) unread.push("a", "aaaa")
  else unread.push(...stringList(address.unread).filter((item): item is DnsFamily => item === "a" || item === "aaaa"))
  if (!Array.isArray(nameserver?.nsRecords) || nameserver.unread === true) unread.push("ns")
  return { ip: stringList(address?.ipRecords), ns: stringList(nameserver?.nsRecords), unread }
}

/** The DNS state the next compile should compare with, or `null` when this one adds nothing sure. */
export function dnsSnapshotToKeep(checks: ScanCheckResult[]): DnsSnapshot | null {
  const history = checks.find((check) => check.id === "dns_history_compare")?.details
  if (history?.reason === "dns_history_unavailable") return null
  const known = history?.current as { ip?: unknown; ns?: unknown } | undefined
  if (known) return { ip: stringList(known.ip), ns: stringList(known.ns) }
  const reading = currentDns(checks)
  return reading.unread.length === 0 ? { ip: reading.ip, ns: reading.ns } : null
}

function patchCheck(check: ScanCheckResult, patch: Partial<ScanCheckResult>): ScanCheckResult {
  return { ...check, ...patch }
}

function rewriteChecks(checks: ScanCheckResult[], history: AccountHistory | null): ScanCheckResult[] {
  const dns = currentDns(checks)
  return checks.map((check) => {
    if (check.id === "dns_history_compare") {
      return patchCheck(check, dnsHistoryPatch(dns, history?.previousDns ?? null))
    }
    if (check.id === "dns_ct_watch") {
      if (check.status === "failed") return check
      const { outcome, details } = compareCertWatch(certFacts(check.details), history?.previousCt.watch)
      const kept = { ...check.details }
      delete kept.newCertIds
      delete kept.baseline
      if (kept.provider === "served") delete kept.provider
      return patchCheck(check, {
        status: "done",
        issueCount: outcome.issueCount,
        severity: outcome.severity,
        summary: outcome.summary,
        details: { ...kept, reason: outcome.reason, signalType: outcome.signalType, ...details },
      })
    }
    if (check.id === "dns_ct_subdomains") {
      const kept = { ...check.details }
      delete kept.baseline
      const baseline = hostBaseline(history?.previousCt.subdomains)
      const partial = isPartialHosts(kept)
      const carry = baseline && (partial || check.status === "failed") ? { baseline } : {}
      if (check.status === "failed") return patchCheck(check, { details: { ...kept, ...carry } })
      const hosts = stringList(kept.hosts)
      const seen = stringList(kept.hostsSeenList)
      const fresh = freshHosts(
        {
          hosts: seen.length > 0 ? seen : hosts,
          provider: typeof kept.provider === "string" ? kept.provider : "crtsh",
          since: (kept.hostSince as Record<string, string> | undefined) ?? {},
        },
        baseline
      )
      return patchCheck(check, {
        summary: ctHostSummary(hosts.length, fresh),
        details: { ...kept, hostCount: hosts.length, newVsLastScan: fresh, ...carry },
      })
    }
    return check
  })
}

function runtimeStatus(checks: ScanCheckResult[]): ScanResult["runtimeSecurityStatus"] {
  const hasConfirmedRisk = checks.some((check) =>
    check.details?.signalType === "confirmed_risk" && (check.severity === "critical" || check.issueCount > 0)
  )
  if (hasConfirmedRisk) return "critical"
  const hasInvestigateSignal = checks.some((check) =>
    (check.details?.signalType === "suspicious_signal" || check.severity === "warning") && check.issueCount > 0
  )
  return hasInvestigateSignal ? "investigate" : "clear"
}

function reseal(result: ScanResult, checks: ScanCheckResult[]): ScanResult {
  const areas = compileAreaScore(checks)
  const totalIssues = checks.reduce((acc, check) => acc + check.issueCount, 0)
  const criticalIssues = checks
    .filter((check) => check.severity === "critical")
    .reduce((acc, check) => acc + check.issueCount, 0)
  const warningIssues = checks
    .filter((check) => check.severity === "warning")
    .reduce((acc, check) => acc + check.issueCount, 0)
  return {
    ...result,
    checks,
    decisionTrace: buildDecisionTrace({
      checks,
      requestedUrl: result.decisionTrace?.requestedUrl || result.targetUrl || result.domain,
      readUrl: result.decisionTrace?.readUrl ?? null,
      scanMode: result.scanMode,
      portrait: result.decisionTrace?.portrait ?? null,
    }),
    trustScore: areas.score ?? 0,
    riskLevel: areas.risk ?? "SAFE",
    areaScores: areas.areas,
    scoreScale: areas.scale,
    runtimeSecurityStatus: runtimeStatus(checks),
    totals: { totalIssues, criticalIssues, warningIssues },
  }
}

/** Drop account-relative comparisons before a row is shared. */
export function stripAccountHistory(result: ScanResult): ScanResult {
  return reseal(result, rewriteChecks(result.checks, null))
}

/** Rebuild DNS and CT comparisons from the caller's own last scan. */
export function withAccountHistory(result: ScanResult, history: AccountHistory): ScanResult {
  return reseal(result, rewriteChecks(result.checks, history))
}
