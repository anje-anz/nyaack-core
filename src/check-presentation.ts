import { DEEP_CORROBORATED_REASON, DEEP_FLOW_CHECK_IDS } from "./deep-verdict"
import { evidenceLayerForCheck } from "./evidence-layers"
import type { ScanCheckResult, ScanResult } from "./types"

export type CheckOutcome = "ok" | "warning" | "critical" | "skipped" | "unavailable" | "pending" | "active"

const SKIPPED_REASON_MARKERS = [
  "_skipped",
  "not_requested",
  "not_configured",
  "web_risk_skipped_tier",
  "ct_skipped_tier",
  "takeover_skipped_tier",
  "js_secrets_skipped_tier",
  "blocked_by_bot_wall",
] as const

export function isCheckSkipped(check: Pick<ScanCheckResult, "details">): boolean {
  const reason = typeof check.details?.reason === "string" ? check.details.reason : ""
  return SKIPPED_REASON_MARKERS.some((marker) => reason.includes(marker))
}

export function classifyCheckOutcome(check: ScanCheckResult): CheckOutcome {
  if (check.status === "active") return "active"
  if (check.status === "pending") return "pending"

  const signalType = check.details?.signalType

  if (isCheckSkipped(check)) {
    return "skipped"
  }

  if (signalType === "technical_failure" || check.status === "failed") {
    return "unavailable"
  }

  if (check.severity === "critical") return "critical"
  if (check.severity === "warning") return "warning"
  return "ok"
}

export function displayOutcome(check: ScanCheckResult): CheckOutcome {
  const outcome = classifyCheckOutcome(check)
  if (outcome !== "critical") return outcome
  const signalType = check.details?.signalType
  if (
    evidenceLayerForCheck(check) === "fact"
    || signalType === "confirmed_risk"
    || check.details?.reason === DEEP_CORROBORATED_REASON
  ) {
    return "critical"
  }
  return "warning"
}

export function isRiskOutcome(outcome: CheckOutcome): boolean {
  return outcome === "warning" || outcome === "critical"
}

export function isExecutedOutcome(outcome: CheckOutcome): boolean {
  return outcome === "ok" || outcome === "warning" || outcome === "critical"
}

export type ScanCoverage = {
  total: number
  executed: number
  skipped: number
  unavailable: number
  deepSkipped: number
  deepIncluded: boolean
}

const DEEP_CHECK_IDS = new Set<string>(DEEP_FLOW_CHECK_IDS)

export function getScanCoverage(checks: ScanCheckResult[]): ScanCoverage {
  let executed = 0
  let skipped = 0
  let unavailable = 0
  let deepSkipped = 0
  let deepIncluded = false

  for (const check of checks) {
    const outcome = classifyCheckOutcome(check)
    if (outcome === "ok" || outcome === "warning" || outcome === "critical") executed += 1
    else if (outcome === "skipped") skipped += 1
    else if (outcome === "unavailable") unavailable += 1

    if (DEEP_CHECK_IDS.has(check.id)) {
      if (outcome === "skipped") deepSkipped += 1
      else deepIncluded = true
    }
  }

  return {
    total: checks.length,
    executed,
    skipped,
    unavailable,
    deepSkipped,
    deepIncluded,
  }
}

export function getCheckExplanation(check: ScanCheckResult): {
  causes: string[]
  actions: string[]
} {
  const details = check.details ?? {}
  const causes = Array.isArray(details.possibleCauses)
    ? details.possibleCauses.filter((item): item is string => typeof item === "string" && item.trim().length > 0)
    : []
  const actions = Array.isArray(details.suggestedActions)
    ? details.suggestedActions.filter((item): item is string => typeof item === "string" && item.trim().length > 0)
    : []
  return { causes, actions }
}

export function verdictFromRiskLevel(riskLevel: ScanResult["riskLevel"] | null): "safe" | "review" | "risk" | "unknown" {
  if (riskLevel === "SAFE") return "safe"
  if (riskLevel === "WARNING") return "review"
  if (riskLevel === "CRITICAL") return "risk"
  return "unknown"
}
