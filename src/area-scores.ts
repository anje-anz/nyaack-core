import { isCheckSkipped } from "./check-presentation"
import { scoreExecutedChecks } from "./trust-score"
import type { RiskLevel, ScanCheckResult } from "./types"

export const AREA_IDS = ["host", "document", "exposure", "reputation", "runtime"] as const

export type AreaId = (typeof AREA_IDS)[number]

export const SCORE_SCALE = "area_min" as const

export const AREA_SCORES_CHECK_ID = "area_scores"

export const AREA_CHECK_IDS: Record<AreaId, readonly string[]> = {
  host: [
    "dns_a_record",
    "dns_nameserver",
    "dns_history_compare",
    "ssl_validity",
    "ssl_expiry",
    "ssl_mismatch",
    "ssl_chain",
    "ssl_key",
    "hosting_ip",
    "security_subdomain_takeover",
    "dnssec_validation",
  ],
  document: [
    "redirect_chain",
    "redirect_meta_js",
    "security_cloaking_hijack",
    "security_headers",
    "security_form_risk",
    "security_cookie_flags",
    "security_phishing",
    "security_seo_spam_signals",
    "security_content_signals",
    "status_code",
  ],
  exposure: [
    "security_sensitive_file_exposure",
    "security_js_secrets",
  ],
  reputation: [
    "security_web_risk",
    "security_openphish",
    "security_threat_consensus",
    "security_reputation",
  ],
  runtime: [
    "security_runtime_behavior",
    "security_deep_flow_analysis",
    "security_runtime_late_redirect",
    "security_runtime_injected_script",
    "security_runtime_supply_chain",
  ],
}

// Giro 8 table. These stay in the dossier and do not move an area.
export const NON_VOTING_CHECK_IDS = [
  "dns_provider",
  "dns_txt_email_auth",
  "dns_mx",
  "dns_mta_sts",
  "dns_caa",
  "dns_dnssec",
  "dns_ct_subdomains",
  "dns_ct_watch",
  "host_vantage",
  "whois_registrar",
  "whois_expiry",
  "whois_rdap_created",
  "whois_rdap_lock",
  "ssl_issuer",
  "ssl_protocol",
  "ssl_ocsp_staple",
  "ssl_ct_proof",
  "redirect_external",
  "hosting_provider",
  "hosting_platform",
  "hosting_geolocation",
  "security_hsts_quality",
  "security_csp_quality",
  "security_cors_quality",
  "security_sri",
  "security_mixed_content",
  "security_permissions_policy",
  "security_coop",
  "security_corp",
  "security_embed_inventory",
  "security_payment_surface",
  "security_embed_risk_profile",
  "security_tracker_signals",
  "security_download_risk",
  "security_security_txt",
  "content_hash",
  "content_sitemap_inventory",
  "content_web_manifest",
  "status_response_time",
] as const

const AREA_BY_CHECK = new Map<string, AreaId>(
  AREA_IDS.flatMap((id) => AREA_CHECK_IDS[id].map((checkId) => [checkId, id] as const))
)

export type AreaScore = {
  id: AreaId
  status: "executed" | "not_executed"
  score: number | null
  risk: RiskLevel | null
}

const RISK_RANK: Record<RiskLevel, number> = { SAFE: 0, WARNING: 1, CRITICAL: 2 }

export function areaOfCheck(id: string): AreaId | null {
  return AREA_BY_CHECK.get(id) ?? null
}

function unresolvedWall(check: ScanCheckResult): boolean {
  const reason = typeof check.details?.reason === "string" ? check.details.reason : ""
  if (reason === "bot_wall_unresolved" || reason.includes("blocked_by_bot_wall")) return true
  return Boolean(check.details?.botWall) && check.details?.botWallResolved === false
}

export function checkCountsInArea(check: ScanCheckResult): boolean {
  if (check.status !== "done" && check.status !== "failed") return false
  if (isCheckSkipped(check)) return false
  if (unresolvedWall(check)) return false
  return true
}

function wallEmptiedDocument(checks: ScanCheckResult[]): boolean {
  const ids = new Set<string>(AREA_CHECK_IDS.document)
  return checks.some((check) => ids.has(check.id) && unresolvedWall(check))
}

export function scoreAreas(checks: ScanCheckResult[]): AreaScore[] {
  const documentUnread = wallEmptiedDocument(checks)
  return AREA_IDS.map((id) => {
    if (id === "document" && documentUnread) {
      return { id, status: "not_executed" as const, score: null, risk: null }
    }
    const ids = new Set(AREA_CHECK_IDS[id])
    const voting = checks.filter((check) => ids.has(check.id) && checkCountsInArea(check))
    if (voting.length === 0) {
      return { id, status: "not_executed" as const, score: null, risk: null }
    }
    const scored = scoreExecutedChecks(voting)
    return { id, status: "executed" as const, score: scored.score, risk: scored.risk }
  })
}

export function generalFromAreas(areas: AreaScore[]): {
  score: number | null
  risk: RiskLevel | null
  scale: typeof SCORE_SCALE
} {
  const executed = areas.filter(
    (area): area is AreaScore & { score: number; risk: RiskLevel } =>
      area.status === "executed" && typeof area.score === "number" && area.risk !== null
  )
  if (executed.length === 0) return { score: null, risk: null, scale: SCORE_SCALE }
  const score = Math.min(...executed.map((area) => area.score))
  const risk = executed.reduce<RiskLevel>((worst, area) => {
    return RISK_RANK[area.risk] > RISK_RANK[worst] ? area.risk : worst
  }, "SAFE")
  return { score, risk, scale: SCORE_SCALE }
}

export function compileAreaScore(checks: ScanCheckResult[]): {
  areas: AreaScore[]
  score: number | null
  risk: RiskLevel | null
  scale: typeof SCORE_SCALE
} {
  const areas = scoreAreas(checks)
  return { areas, ...generalFromAreas(areas) }
}

export function areasOnFace(areas: AreaScore[]): AreaScore[] {
  return areas.filter((area) => area.id !== "runtime" || area.status === "executed")
}

export function parseAreaScores(value: unknown): AreaScore[] | null {
  if (!Array.isArray(value) || value.length !== AREA_IDS.length) return null
  const parsed: AreaScore[] = []
  for (let index = 0; index < AREA_IDS.length; index += 1) {
    const item = value[index]
    if (!item || typeof item !== "object") return null
    const record = item as Record<string, unknown>
    if (record.id !== AREA_IDS[index]) return null
    if (record.status !== "executed" && record.status !== "not_executed") return null
    const score = typeof record.score === "number" && Number.isFinite(record.score) ? record.score : null
    const risk = record.risk === "SAFE" || record.risk === "WARNING" || record.risk === "CRITICAL"
      ? record.risk
      : null
    parsed.push({
      id: AREA_IDS[index],
      status: record.status,
      score: record.status === "executed" ? score : null,
      risk: record.status === "executed" ? risk : null,
    })
  }
  return parsed
}
