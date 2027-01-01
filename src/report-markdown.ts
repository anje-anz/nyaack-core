import type { AreaScore } from "./area-scores"
import { publicCheckDetails, publicDetailFactLines } from "./check-details"
import { documentsMatch } from "./decision-trace"
import { namedNeighbors } from "./named-neighbors"
import type { OriginPortrait } from "./portrait"
import { displayOutcome } from "./check-presentation"
import { evidenceLayerForCheck, type ScanLimitationId, type ScanNarrative } from "./scan-narrative"
import { shareImageUrlFromChecks } from "./share-image"
import type { DomainInfo, ScanCheckResult, ScanMode, ScanResult } from "./types"

export type ScanExportInput = {
  domain: string
  hostname?: string
  targetUrl?: string
  scanMode?: ScanMode | string | null
  riskLevel?: ScanResult["riskLevel"] | string | null
  trustScore?: number | null
  areaScores?: AreaScore[] | null
  securityRecommendations?: string[]
  checks: ScanCheckResult[]
  narrative?: ScanNarrative
  verdictSentence?: string
  generatedAt?: string
  portrait?: OriginPortrait
  domainInfo?: DomainInfo | null
  readUrl?: string | null
}

export const OMIT_DETAIL_KEYS = new Set([
  "findings",
  "evidence",
  "html",
  "sample",
  "body",
  "credentials",
  "summary",
])

function safeDetails(details: ScanCheckResult["details"]): Record<string, unknown> {
  return publicCheckDetails(details)
}

function limitationLine(id: ScanLimitationId): string {
  return id
}

export function scanResultToMarkdown(result: ScanExportInput): string {
  const mode = result.scanMode ?? "hybrid"
  const narrative = result.narrative
  const lines: string[] = [
    `# nyaack report — ${result.domain}`,
    "",
    "nyaack compiles domain evidence. It is not a pentest, port scan, or authenticated audit.",
    "",
    `- Mode: ${mode}`,
    `- Risk: ${result.riskLevel ?? "UNKNOWN"}`,
    `- Trust: ${result.trustScore ?? "n/a"}`,
  ]
  if (result.areaScores && result.areaScores.length > 0) {
    lines.push("", "## Areas")
    for (const area of result.areaScores) {
      lines.push(
        area.status === "executed"
          ? `- ${area.id}: ${area.score ?? "n/a"} ${area.risk ?? ""}`.trim()
          : `- ${area.id}: not executed`
      )
    }
  }
  if (narrative) {
    lines.push(
      `- Coverage: ${narrative.coverage.executed} executed · ${narrative.coverage.skipped} skipped · ${narrative.coverage.unavailable} unavailable`
    )
    lines.push(`- deep: ${narrative.coverage.deepIncluded ? "included" : "not run"}`)
    lines.push(`- Bot wall: ${narrative.botWall ? "yes" : "no"}`)
  }
  const portrait = result.portrait
  if (portrait) {
    lines.push("", "## Portrait")
    lines.push(`- Subject: ${portrait.subject}`)
    lines.push(`- URL: ${portrait.targetUrl}`)
    const readUrl = result.narrative?.trace.readUrl ?? result.readUrl ?? null
    const requestedUrl = result.narrative?.trace.requestedUrl || portrait.targetUrl
    if (readUrl && !documentsMatch(requestedUrl, readUrl)) {
      lines.push(`- Requested: ${requestedUrl}`)
      lines.push(`- Read: ${readUrl} (DNS/TLS of ${portrait.hostname})`)
    }
    lines.push(`- Kind: ${portrait.kind} (${portrait.reason})`)
    lines.push(`- Silhouette: ${portrait.silhouette}`)
    lines.push(`- Occlusion: ${portrait.occlusion}`)
    lines.push(
      portrait.subject === "page"
        ? `- Compiled: ${portrait.targetUrl} (DNS/TLS of ${portrait.hostname}; other paths on this host were not opened)`
        : `- Compiled: ${portrait.targetUrl} (DNS/TLS of ${portrait.hostname})`
    )
    const neighbors = namedNeighbors({
      checks: result.checks,
      portrait,
      scanMode: (result.scanMode as ScanMode | null) ?? "hybrid",
    })
    if (neighbors.length > 0) {
      lines.push("", "## Named, not compiled")
      for (const neighbor of neighbors) {
        lines.push(`- ${neighbor.source} · ${neighbor.relation}: ${neighbor.compileUrl}`)
      }
    }
  }
  if (result.verdictSentence) {
    lines.push("", "## Verdict", result.verdictSentence)
  }
  if (narrative) {
    lines.push("", "## Findings")
    lines.push(`- Facts: ${narrative.facts.map((item) => item.reason ?? item.id).join(", ") || "none"}`)
    lines.push(`- Hypotheses: ${narrative.hypotheses.map((item) => item.reason ?? item.id).join(", ") || "none"}`)
    lines.push(`- Hygiene: ${narrative.hygiene.map((item) => item.reason ?? item.id).join(", ") || "none"}`)
    if (narrative.trace.anomalies.length > 0) {
      lines.push(`- Consistency: ${narrative.trace.anomalies.join(", ")}`)
    }
    const cognitive = narrative.trace.cognitive
    lines.push(
      cognitive.needed
        ? `- Open: ${cognitive.dispositions.map((item) => `${item.caseId} (${item.because})`).join(", ")}`
        : `- Further step not needed: ${cognitive.reason}`
    )
    lines.push("", "## This scan did not")
    for (const id of narrative.limitations) {
      lines.push(`- ${limitationLine(id)}`)
    }
  }
  lines.push("", "## Actions", ...(result.securityRecommendations ?? []).map((item) => `- ${item}`), "", "## Checks")
  for (const check of result.checks) {
    const details = safeDetails(check.details)
    const reason = typeof details.reason === "string" ? details.reason : "n/a"
    const layer = evidenceLayerForCheck(check)
    const outcome = displayOutcome(check)
    lines.push(`### ${check.id} (${layer} · ${outcome} · ${check.severity})`)
    lines.push(check.summary)
    lines.push(`Reason: ${reason}`)
    if (typeof details.signalType === "string") lines.push(`Signal: ${details.signalType}`)
    for (const line of publicDetailFactLines(check.details)) {
      lines.push(line)
    }
    lines.push("")
  }
  lines.push("_Secrets, file bodies, and GitHub snippets are never included._")
  return lines.join("\n")
}

export function scanResultToExportPayload(result: ScanExportInput): Record<string, unknown> {
  const narrative = result.narrative
  return {
    product: "nyaack",
    thesis: "passive domain evidence compiler, not a pentest",
    domain: result.domain,
    hostname: result.hostname ?? result.portrait?.hostname ?? null,
    targetUrl: result.targetUrl ?? result.portrait?.targetUrl ?? null,
    readUrl: result.narrative?.trace.readUrl ?? result.readUrl ?? null,
    generatedAt: result.generatedAt ?? new Date().toISOString(),
    scanMode: result.scanMode ?? "hybrid",
    riskLevel: result.riskLevel ?? null,
    trustScore: result.trustScore ?? null,
    scoreScale: result.areaScores && result.areaScores.length > 0 ? "area_min" : null,
    areaScores: result.areaScores ?? null,
    verdict: result.verdictSentence ?? null,
    shareImageUrl: shareImageUrlFromChecks(result.checks),
    portrait: result.portrait
      ? {
          kind: result.portrait.kind,
          reason: result.portrait.reason,
          subject: result.portrait.subject,
          hostname: result.portrait.hostname,
          targetUrl: result.portrait.targetUrl,
          pathname: result.portrait.pathname,
          platform: result.portrait.platform,
          architecture: result.portrait.architecture,
          silhouette: result.portrait.silhouette,
          occlusion: result.portrait.occlusion,
          confidence: result.portrait.confidence,
        }
      : null,
    coverage: narrative?.coverage ?? null,
    botWall: narrative?.botWall ?? null,
    limitations: narrative?.limitations ?? ["nuclei", "port_scan", "auth", "secret_dump"],
    findings: {
      facts: narrative?.facts ?? [],
      hypotheses: narrative?.hypotheses ?? [],
      hygiene: narrative?.hygiene ?? [],
    },
    actions: result.securityRecommendations ?? [],
    domainInfo: result.domainInfo ?? null,
    checks: result.checks.map((check) => {
      const details = safeDetails(check.details)
      return {
        id: check.id,
        layer: narrative?.trace.entries.find((entry) => entry.id === check.id)?.layer ?? evidenceLayerForCheck(check),
        outcome: displayOutcome(check),
        severity: check.severity,
        status: check.status,
        issueCount: check.issueCount,
        summary: check.summary,
        reason: typeof details.reason === "string" ? details.reason : null,
        signalType: typeof details.signalType === "string" ? details.signalType : null,
        confidence: typeof details.confidence === "string" ? details.confidence : null,
        details,
      }
    }),
  }
}

export function scanResultToJson(result: ScanExportInput): string {
  return `${JSON.stringify(scanResultToExportPayload(result), null, 2)}\n`
}

export function downloadMarkdownFilename(domain: string): string {
  const safe = domain.replace(/[^a-z0-9.-]+/gi, "_")
  return `nyaack-${safe}.md`
}

export function downloadJsonFilename(domain: string): string {
  const safe = domain.replace(/[^a-z0-9.-]+/gi, "_")
  return `nyaack-${safe}.json`
}

export type { ScanResult }
