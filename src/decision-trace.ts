import { extractApexDomain } from "./validation"
import { classifyCheckOutcome, type CheckOutcome } from "./check-presentation"
import { evidenceLayerForCheck, type EvidenceLayer } from "./evidence-layers"
import type { IssueSeverity, ScanCheckResult, ScanMode } from "./types"

export const CONSISTENCY_ANOMALIES = [
  "redirect_external_without_cloaking_signal",
  "runtime_fetch_failed_but_deep_flow_clean",
  "cloaking_signal_without_external_redirect",
] as const

export type ConsistencyAnomaly = (typeof CONSISTENCY_ANOMALIES)[number]

export type DecisionTracePortrait = {
  kind: string
  subject: "origin" | "page"
}

export type DecisionTraceEntry = {
  id: string
  layer: EvidenceLayer
  reason: string | null
  signalType: string | null
  severity: IssueSeverity
  issueCount: number
  outcome: CheckOutcome
}

export type GateSkipReason = "not_ambiguous" | "already_classified" | "not_deep"

export type ResidueDisposition = {
  caseId: string
  kind: "check" | "anomaly" | "visual"
  action: "hold"
  because: string
  contributors: string[]
}

export type CognitiveStep = {
  needed: boolean
  reason: GateSkipReason | null
  dispositions: ResidueDisposition[]
}

export type DecisionTrace = {
  requestedUrl: string
  readUrl: string | null
  scanMode: ScanMode | null
  portrait: DecisionTracePortrait | null
  entries: DecisionTraceEntry[]
  anomalies: ConsistencyAnomaly[]
  cognitive: CognitiveStep
}

const DEEP_CHECK_IDS = new Set([
  "security_runtime_behavior",
  "security_deep_flow_analysis",
  "security_runtime_late_redirect",
  "security_runtime_injected_script",
  "security_runtime_supply_chain",
])

const ANOMALY_CITES: Record<ConsistencyAnomaly, readonly string[]> = {
  redirect_external_without_cloaking_signal: ["redirect_external", "security_cloaking_hijack"],
  runtime_fetch_failed_but_deep_flow_clean: ["security_runtime_behavior", "security_deep_flow_analysis"],
  cloaking_signal_without_external_redirect: ["security_cloaking_hijack", "redirect_external"],
}

export function checksInResidueFamily(item: { caseId: string; kind: "check" | "anomaly" | "visual" }): string[] {
  if (item.kind === "check") return [item.caseId]
  if (item.kind === "anomaly" && item.caseId in ANOMALY_CITES) {
    return [...ANOMALY_CITES[item.caseId as ConsistencyAnomaly]]
  }
  return []
}

const NAMED_WALLS = new Set(["vercel_challenge", "cloudflare_challenge"])

function executed(outcome: CheckOutcome): boolean {
  return outcome === "ok" || outcome === "warning" || outcome === "critical"
}

function wallKinds(checks: ScanCheckResult[]): Set<string> {
  const kinds = new Set<string>()
  for (const check of checks) {
    const wall = check.details?.botWall
    if (typeof wall === "string" && wall.length > 0) kinds.add(wall)
  }
  return kinds
}

function citedByAnomalies(anomalies: ConsistencyAnomaly[]): Set<string> {
  const ids = new Set<string>()
  for (const anomaly of anomalies) {
    for (const id of ANOMALY_CITES[anomaly]) ids.add(id)
  }
  return ids
}

function staysClosed(entry: DecisionTraceEntry, cited: Set<string>): boolean {
  if (entry.outcome === "skipped") return true
  if (entry.signalType === "technical_failure" || entry.signalType === "confirmed_risk") return true
  if (entry.layer === "fact") return true
  if (entry.layer === "hygiene" && !cited.has(entry.id)) return true
  return false
}

export function applyResidueGate(input: {
  entries: DecisionTraceEntry[]
  checks: ScanCheckResult[]
  anomalies: ConsistencyAnomaly[]
}): CognitiveStep {
  const cited = citedByAnomalies(input.anomalies)
  const dispositions: ResidueDisposition[] = []

  for (const entry of input.entries) {
    if (staysClosed(entry, cited)) continue
    const hypothesisOpen = entry.layer === "hypothesis" && entry.signalType === "suspicious_signal"
    const citedOpen = cited.has(entry.id)
    if (!hypothesisOpen && !citedOpen) continue
    dispositions.push({
      caseId: entry.id,
      kind: "check",
      action: "hold",
      because: entry.reason ?? entry.id,
      contributors: [entry.layer, entry.signalType ?? "none"],
    })
  }

  for (const anomaly of input.anomalies) {
    dispositions.push({
      caseId: anomaly,
      kind: "anomaly",
      action: "hold",
      because: anomaly,
      contributors: [...ANOMALY_CITES[anomaly]],
    })
  }

  const deepExecuted = input.entries.some((entry) => DEEP_CHECK_IDS.has(entry.id) && executed(entry.outcome))
  const walls = wallKinds(input.checks)
  const namedWall = [...walls].some((kind) => NAMED_WALLS.has(kind))
  if (deepExecuted && !namedWall && walls.has("unknown_interstitial")) {
    dispositions.push({
      caseId: "visual",
      kind: "visual",
      action: "hold",
      because: "unknown_interstitial",
      contributors: ["unknown_interstitial"],
    })
  }

  if (dispositions.length > 0) {
    return { needed: true, reason: null, dispositions }
  }

  const reason: GateSkipReason = namedWall
    ? "already_classified"
    : deepExecuted
      ? "not_ambiguous"
      : "not_deep"
  return { needed: false, reason, dispositions: [] }
}

function reasonOf(check: ScanCheckResult): string | null {
  return typeof check.details?.reason === "string" && check.details.reason.length > 0
    ? check.details.reason
    : null
}

function signalTypeOf(check: ScanCheckResult): string | null {
  return typeof check.details?.signalType === "string" && check.details.signalType.length > 0
    ? check.details.signalType
    : null
}

function pathnameKey(pathname: string): string {
  if (pathname.length > 1 && pathname.endsWith("/")) return pathname.slice(0, -1)
  return pathname
}

export function documentsMatch(left: string, right: string): boolean {
  try {
    const a = new URL(left)
    const b = new URL(right)
    return (
      a.origin === b.origin
      && pathnameKey(a.pathname) === pathnameKey(b.pathname)
      && a.search === b.search
    )
  } catch {
    return left === right
  }
}

/** example.com to www.example.com changes host, not site. */
function staysOnSite(check: ScanCheckResult | undefined): boolean {
  const start = check?.details?.startHostname
  const final = check?.details?.finalHostname
  return typeof start === "string" && typeof final === "string" && extractApexDomain(start) === extractApexDomain(final)
}

export function collectConsistencyAnomalies(checks: ScanCheckResult[]): ConsistencyAnomaly[] {
  const redirectExternal = checks.find((check) => check.id === "redirect_external")
  const cloaking = checks.find((check) => check.id === "security_cloaking_hijack")
  const runtime = checks.find((check) => check.id === "security_runtime_behavior")
  const deepFlow = checks.find((check) => check.id === "security_deep_flow_analysis")
  const anomalies: ConsistencyAnomaly[] = []

  const redirectOffsite = redirectExternal?.details?.reason === "redirect_external_offsite"
  if (redirectOffsite && !staysOnSite(redirectExternal) && cloaking?.issueCount === 0) {
    anomalies.push("redirect_external_without_cloaking_signal")
  }
  if (runtime?.status === "failed" && deepFlow?.status === "done" && deepFlow.issueCount === 0) {
    anomalies.push("runtime_fetch_failed_but_deep_flow_clean")
  }
  if (cloaking?.issueCount && !redirectOffsite) {
    anomalies.push("cloaking_signal_without_external_redirect")
  }

  return anomalies
}

export function buildDecisionTrace(input: {
  checks: ScanCheckResult[]
  requestedUrl: string
  readUrl?: string | null
  scanMode?: ScanMode | null
  portrait?: DecisionTracePortrait | null
}): DecisionTrace {
  const readUrl = input.readUrl?.trim() ? input.readUrl.trim() : null
  const entries = input.checks.map((check) => ({
    id: check.id,
    layer: evidenceLayerForCheck(check),
    reason: reasonOf(check),
    signalType: signalTypeOf(check),
    severity: check.severity,
    issueCount: check.issueCount,
    outcome: classifyCheckOutcome(check),
  }))
  const anomalies = collectConsistencyAnomalies(input.checks)
  return {
    requestedUrl: input.requestedUrl.trim(),
    readUrl,
    scanMode: input.scanMode ?? null,
    portrait: input.portrait ?? null,
    entries,
    anomalies,
    cognitive: applyResidueGate({ entries, checks: input.checks, anomalies }),
  }
}
