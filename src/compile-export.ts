import { buildOriginPortrait } from "./portrait"
import { scanResultToExportPayload, scanResultToMarkdown, type ScanExportInput } from "./report-markdown"
import { buildScanNarrative } from "./scan-narrative"
import type { ScanResult } from "./types"

export function scanResultToExportInput(result: ScanResult): ScanExportInput {
  const portrait = buildOriginPortrait({
    hostname: result.hostname ?? result.domain,
    targetUrl: result.targetUrl,
    checks: result.checks,
    domainInfo: result.domainInfo,
  })
  const narrative = buildScanNarrative({
    checks: result.checks,
    scanMode: result.scanMode,
    requestedUrl: result.targetUrl ?? portrait.targetUrl,
    readUrl: result.decisionTrace?.readUrl ?? null,
    portrait: { kind: portrait.kind, subject: portrait.subject },
  })
  return {
    domain: result.domain,
    hostname: portrait.hostname,
    targetUrl: portrait.targetUrl,
    readUrl: result.decisionTrace?.readUrl ?? null,
    scanMode: result.scanMode,
    riskLevel: result.riskLevel,
    trustScore: result.trustScore,
    areaScores: result.areaScores,
    securityRecommendations: result.securityRecommendations,
    checks: result.checks,
    narrative,
    portrait,
    domainInfo: result.domainInfo,
  }
}

export function exportPayloadFromResult(result: ScanResult): Record<string, unknown> {
  return scanResultToExportPayload(scanResultToExportInput(result))
}

export function markdownFromResult(result: ScanResult): string {
  return scanResultToMarkdown(scanResultToExportInput(result))
}

export function markdownFromStoredPayload(payload: Record<string, unknown>): string | null {
  if (typeof payload.domain !== "string" && typeof payload.subject !== "string") return null
  const title = typeof payload.domain === "string" ? payload.domain : String(payload.subject)
  const lines = [
    `# nyaack report — ${title}`,
    "",
    typeof payload.thesis === "string" ? payload.thesis : "nyaack compiles domain evidence. It is not a pentest.",
    "",
    `- Mode: ${String(payload.scanMode ?? "hybrid")}`,
    `- Risk: ${String(payload.riskLevel ?? "UNKNOWN")}`,
    `- Trust: ${payload.trustScore ?? "n/a"}`,
  ]
  if (Array.isArray(payload.checks)) {
    lines.push("", "## Checks")
    for (const raw of payload.checks) {
      if (!raw || typeof raw !== "object") continue
      const check = raw as Record<string, unknown>
      lines.push(`- ${String(check.id ?? "check")}: ${String(check.outcome ?? check.status ?? "")} ${check.reason ? `(${String(check.reason)})` : ""}`.trim())
    }
  }
  if (payload.deep && typeof payload.deep === "object") {
    lines.push("", "## deep")
    const deep = payload.deep as Record<string, unknown>
    lines.push(`- Status: ${String(deep.runtimeStatus ?? "")}`)
    if (Array.isArray(deep.artifacts)) {
      for (const raw of deep.artifacts) {
        if (!raw || typeof raw !== "object") continue
        const artifact = raw as Record<string, unknown>
        lines.push(`- ${String(artifact.type ?? "artifact")}: ${String(artifact.summary ?? "")}`)
      }
    }
  }
  lines.push("", "_Not a pentest. Trust is a summary, not a seal._")
  return `${lines.join("\n")}\n`
}
