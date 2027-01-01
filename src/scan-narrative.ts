import {
  classifyCheckOutcome,
  displayOutcome,
  getScanCoverage,
  isRiskOutcome,
  type CheckOutcome,
  type ScanCoverage,
} from "./check-presentation"
import { buildDecisionTrace, type DecisionTrace, type DecisionTracePortrait } from "./decision-trace"
import { evidenceLayerForCheck, type EvidenceLayer } from "./evidence-layers"
import type { ScanCheckResult, ScanMode } from "./types"

export type { EvidenceLayer }
export { evidenceLayerForCheck }

export type ScanLimitationId =
  | "nuclei"
  | "port_scan"
  | "auth"
  | "secret_dump"
  | "deep"
  | "ct"
  | "takeover"
  | "js_secrets"
  | "web_risk"
  | "bot_wall"
  | "client_routes_not_executed"
  | "sitemap"

export type NarrativeFinding = {
  id: string
  reason: string | null
  layer: EvidenceLayer
  outcome: CheckOutcome
  signalType: string | null
}

export type LayerGroup = {
  layer: EvidenceLayer | "deferred"
  checks: ScanCheckResult[]
}

export type ScanNarrative = {
  facts: NarrativeFinding[]
  hypotheses: NarrativeFinding[]
  hygiene: NarrativeFinding[]
  decisionChecks: ScanCheckResult[]
  layerGroups: LayerGroup[]
  limitations: ScanLimitationId[]
  botWall: boolean
  scanMode: ScanMode | null
  coverage: ScanCoverage
  trace: DecisionTrace
}

const DECISION_LIMIT = 12
const ALWAYS_LIMITATIONS: ScanLimitationId[] = ["nuclei", "port_scan", "auth", "secret_dump"]
const LIMITATION_ORDER: ScanLimitationId[] = [
  "deep",
  "client_routes_not_executed",
  "sitemap",
  "bot_wall",
  "ct",
  "takeover",
  "js_secrets",
  "web_risk",
  "nuclei",
  "port_scan",
  "auth",
  "secret_dump",
]

function reasonOf(check: ScanCheckResult): string {
  return typeof check.details?.reason === "string" ? check.details.reason : ""
}

function signalTypeOf(check: ScanCheckResult): string | null {
  return typeof check.details?.signalType === "string" ? check.details.signalType : null
}

export function hasBotWallSignal(checks: ScanCheckResult[]): boolean {
  return checks.some((check) => {
    if (reasonOf(check).includes("bot_wall")) return true
    const botWall = check.details?.botWall
    return botWall === true || (typeof botWall === "string" && botWall.length > 0)
  })
}

function reasonIncludes(checks: ScanCheckResult[], marker: string): boolean {
  return checks.some((check) => reasonOf(check).includes(marker))
}

export function collectScanLimitations(input: {
  scanMode: ScanMode | null
  checks: ScanCheckResult[]
  deepIncluded: boolean
  spaOrApp?: boolean
}): ScanLimitationId[] {
  const found = new Set<ScanLimitationId>(ALWAYS_LIMITATIONS)
  if (!input.deepIncluded) found.add("deep")
  if (input.spaOrApp && !input.deepIncluded) found.add("client_routes_not_executed")
  if (hasBotWallSignal(input.checks)) found.add("bot_wall")
  if (input.scanMode === "passive" || reasonIncludes(input.checks, "ct_skipped_tier")) found.add("ct")
  if (input.scanMode === "passive" || reasonIncludes(input.checks, "takeover_skipped_tier")) found.add("takeover")
  if (input.scanMode === "passive" || reasonIncludes(input.checks, "js_secrets_skipped_tier")) found.add("js_secrets")
  if (input.scanMode === "passive" || reasonIncludes(input.checks, "web_risk_skipped_tier")) found.add("web_risk")
  if (input.scanMode === "passive" || reasonIncludes(input.checks, "sitemap_skipped_tier")) found.add("sitemap")
  return LIMITATION_ORDER.filter((id) => found.has(id))
}

function layerLookup(trace: DecisionTrace): (check: ScanCheckResult) => EvidenceLayer {
  const byId = new Map(trace.entries.map((entry) => [entry.id, entry.layer]))
  return (check) => byId.get(check.id) ?? evidenceLayerForCheck(check)
}

function toFinding(check: ScanCheckResult, layerOf: (check: ScanCheckResult) => EvidenceLayer): NarrativeFinding {
  return {
    id: check.id,
    reason: reasonOf(check) || null,
    layer: layerOf(check),
    outcome: displayOutcome(check),
    signalType: signalTypeOf(check),
  }
}

function outcomeWeight(outcome: CheckOutcome): number {
  if (outcome === "critical") return 0
  if (outcome === "warning") return 1
  if (outcome === "unavailable") return 2
  if (outcome === "active") return 3
  if (outcome === "pending") return 4
  if (outcome === "ok") return 5
  return 6
}

function layerWeight(layer: EvidenceLayer): number {
  if (layer === "fact") return 0
  if (layer === "hypothesis") return 1
  return 2
}

function sortDecisionChecks(
  checks: ScanCheckResult[],
  layerOf: (check: ScanCheckResult) => EvidenceLayer
): ScanCheckResult[] {
  return [...checks].sort((a, b) => {
    const layerDelta = layerWeight(layerOf(a)) - layerWeight(layerOf(b))
    if (layerDelta !== 0) return layerDelta
    const outcomeDelta = outcomeWeight(displayOutcome(a)) - outcomeWeight(displayOutcome(b))
    if (outcomeDelta !== 0) return outcomeDelta
    return a.id.localeCompare(b.id)
  })
}

function sortLayerChecks(checks: ScanCheckResult[]): ScanCheckResult[] {
  return [...checks].sort((a, b) => {
    const outcomeDelta = outcomeWeight(displayOutcome(a)) - outcomeWeight(displayOutcome(b))
    if (outcomeDelta !== 0) return outcomeDelta
    return a.id.localeCompare(b.id)
  })
}

export function joinFindingLabels(labels: string[], max = 3): string {
  if (labels.length === 0) return ""
  const visible = labels.slice(0, max)
  const extra = labels.length - visible.length
  return extra > 0 ? `${visible.join(", ")} +${extra}` : visible.join(", ")
}

const DECISION_LAYER_ORDER: EvidenceLayer[] = ["fact", "hypothesis", "hygiene"]

export function decisionLayerGroups(checks: ScanCheckResult[]): LayerGroup[] {
  const layerOf = layerLookup(buildDecisionTrace({ checks, requestedUrl: "" }))
  const byLayer: Record<EvidenceLayer, ScanCheckResult[]> = {
    fact: [],
    hypothesis: [],
    hygiene: [],
  }
  for (const check of checks) {
    byLayer[layerOf(check)].push(check)
  }
  return DECISION_LAYER_ORDER
    .map((layer) => ({ layer, checks: byLayer[layer] }))
    .filter((group) => group.checks.length > 0)
}

export function buildScanNarrative(input: {
  checks: ScanCheckResult[]
  scanMode: ScanMode | null
  deepIncluded?: boolean
  spaOrApp?: boolean
  requestedUrl?: string | null
  readUrl?: string | null
  portrait?: DecisionTracePortrait | null
}): ScanNarrative {
  const trace = buildDecisionTrace({
    checks: input.checks,
    requestedUrl: input.requestedUrl ?? "",
    readUrl: input.readUrl,
    scanMode: input.scanMode,
    portrait: input.portrait,
  })
  const layerOf = layerLookup(trace)
  const coverage = getScanCoverage(input.checks)
  const deepIncluded = input.deepIncluded ?? coverage.deepIncluded
  const riskChecks = input.checks.filter((check) => isRiskOutcome(classifyCheckOutcome(check)))
  const facts = riskChecks.filter((check) => layerOf(check) === "fact").map((check) => toFinding(check, layerOf))
  const hypotheses = riskChecks.filter((check) => layerOf(check) === "hypothesis").map((check) => toFinding(check, layerOf))
  const hygiene = riskChecks.filter((check) => layerOf(check) === "hygiene").map((check) => toFinding(check, layerOf))

  const executed = input.checks.filter((check) => {
    const outcome = classifyCheckOutcome(check)
    return outcome === "ok" || outcome === "warning" || outcome === "critical"
  })
  const deferred = input.checks.filter((check) => {
    const outcome = classifyCheckOutcome(check)
    return outcome === "skipped" || outcome === "unavailable"
  })

  const layerGroups: LayerGroup[] = [
    { layer: "fact", checks: sortLayerChecks(executed.filter((check) => layerOf(check) === "fact")) },
    { layer: "hypothesis", checks: sortLayerChecks(executed.filter((check) => layerOf(check) === "hypothesis")) },
    { layer: "hygiene", checks: sortLayerChecks(executed.filter((check) => layerOf(check) === "hygiene")) },
    { layer: "deferred", checks: sortLayerChecks(deferred) },
  ]

  return {
    facts,
    hypotheses,
    hygiene,
    decisionChecks: sortDecisionChecks(riskChecks, layerOf).slice(0, DECISION_LIMIT),
    layerGroups,
    limitations: collectScanLimitations({
      scanMode: input.scanMode,
      checks: input.checks,
      deepIncluded,
      spaOrApp: input.spaOrApp,
    }),
    botWall: hasBotWallSignal(input.checks),
    scanMode: input.scanMode,
    coverage,
    trace,
  }
}
