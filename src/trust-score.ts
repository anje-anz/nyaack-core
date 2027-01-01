import { DEEP_CORROBORATED_REASON } from "./deep-verdict"
import type { RiskLevel, ScanCheckResult } from "./types"

export function scoreExecutedChecks(checks: ScanCheckResult[]): { score: number; risk: RiskLevel } {
  const weightedPenalty = checks.reduce((acc, check) => {
    const signalType = typeof check.details?.signalType === "string"
      ? check.details.signalType
      : null
    if (check.severity === "critical") {
      if (signalType === "confirmed_risk") return acc + 10
      return acc + 6
    }
    if (check.severity === "warning") {
      if (signalType === "technical_failure") return acc + 1
      return acc + 2
    }
    return acc
  }, 0)
  const score = Math.max(0, Math.min(100, 100 - weightedPenalty))
  const confirmedCriticalSignals = checks.filter((check) =>
    check.severity === "critical" && check.details?.signalType === "confirmed_risk"
  ).length
  const suspiciousCriticalSignals = checks.filter((check) =>
    check.severity === "critical" && check.details?.signalType !== "confirmed_risk"
  ).length
  // Two different signals already agree inside this one check.
  const corroborated = checks.some((check) =>
    check.severity === "critical" && check.details?.reason === DEEP_CORROBORATED_REASON
  )
  const risk: RiskLevel =
    confirmedCriticalSignals >= 1 || score < 35
      ? "CRITICAL"
      : suspiciousCriticalSignals >= 2 || corroborated || score < 70
        ? "WARNING"
        : "SAFE"
  return { score, risk }
}

export function calculateTrustScore(checks: ScanCheckResult[]): { score: number; risk: RiskLevel } {
  const scored = checks.filter((check) => check.status === "done" || check.status === "failed")
  return scoreExecutedChecks(scored)
}
