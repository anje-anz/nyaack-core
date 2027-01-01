import { CHECK_DEFINITIONS } from "./checks"
import { DEEP_FLOW_CHECK_IDS } from "./deep-report"
import type { ScanCheckResult, ScanMode } from "./types"

export const API_PROFILES = ["full", "dns", "tls", "http", "content", "threat"] as const
export type ApiProfile = (typeof API_PROFILES)[number]

export const API_COMPILE_LIMIT = 10
export const API_DEEP_LIMIT = 3

const DEEP_ONLY = new Set<string>(DEEP_FLOW_CHECK_IDS)

const PROFILE_IDS: Record<Exclude<ApiProfile, "full">, readonly string[]> = {
  dns: [
    "dns_a_record",
    "dns_nameserver",
    "dns_history_compare",
    "dns_provider",
    "dns_txt_email_auth",
    "dns_mx",
    "dns_mta_sts",
    "dns_caa",
    "dns_dnssec",
    "dnssec_validation",
    "dns_ct_subdomains",
    "dns_ct_watch",
    "whois_registrar",
    "whois_expiry",
    "whois_rdap_created",
    "whois_rdap_lock",
    "host_vantage",
  ],
  tls: ["ssl_validity", "ssl_expiry", "ssl_issuer", "ssl_mismatch", "ssl_chain", "ssl_key", "ssl_protocol", "ssl_ocsp_staple", "ssl_ct_proof"],
  http: [
    "redirect_chain",
    "redirect_external",
    "redirect_meta_js",
    "security_cloaking_hijack",
    "security_headers",
    "security_hsts_quality",
    "security_csp_quality",
    "security_cors_quality",
    "security_sri",
    "security_mixed_content",
    "security_permissions_policy",
    "security_coop",
    "security_corp",
    "security_cookie_flags",
    "security_security_txt",
    "status_code",
    "status_response_time",
  ],
  content: [
    "content_hash",
    "content_sitemap_inventory",
    "content_web_manifest",
    "security_sensitive_file_exposure",
    "security_embed_inventory",
    "security_payment_surface",
    "security_embed_risk_profile",
    "security_tracker_signals",
    "security_form_risk",
    "security_download_risk",
    "security_seo_spam_signals",
    "security_content_signals",
  ],
  threat: [
    "security_web_risk",
    "security_openphish",
    "security_threat_consensus",
    "security_phishing",
    "security_reputation",
    "security_subdomain_takeover",
    "security_js_secrets",
  ],
}

const KNOWN = new Set(CHECK_DEFINITIONS.map((item) => item.id))

export function isDeepOnlyCheck(id: string): boolean {
  return DEEP_ONLY.has(id)
}

export function minModeForCheck(id: string): ScanMode {
  return isDeepOnlyCheck(id) ? "deep" : "hybrid"
}

export function profilesForCheck(id: string): ApiProfile[] {
  const tags: ApiProfile[] = []
  for (const profile of ["dns", "tls", "http", "content", "threat"] as const) {
    if (PROFILE_IDS[profile].includes(id)) tags.push(profile)
  }
  tags.push("full")
  return tags
}

export function expandProfile(profile: ApiProfile, mode: ScanMode): string[] {
  if (profile === "full") {
    return CHECK_DEFINITIONS.map((item) => item.id).filter((id) => mode === "deep" || !isDeepOnlyCheck(id))
  }
  return [...PROFILE_IDS[profile]]
}

export function resolveCompileChecks(input: {
  mode: ScanMode
  profile?: string | null
  checks?: string[] | null
}): { ids: string[] } | { error: "unknown_profile" | "unknown_checks"; checks?: string[] } {
  const explicit = (input.checks ?? []).map((id) => id.trim()).filter(Boolean)
  if (explicit.length > 0) {
    const unknown = [...new Set(explicit.filter((id) => !KNOWN.has(id)))]
    if (unknown.length > 0) return { error: "unknown_checks", checks: unknown }
    return { ids: [...new Set(explicit)] }
  }
  const profile = (input.profile ?? "full").trim()
  if (!API_PROFILES.includes(profile as ApiProfile)) return { error: "unknown_profile" }
  return { ids: expandProfile(profile as ApiProfile, input.mode) }
}

export function notRequestedCheck(base: ScanCheckResult): ScanCheckResult {
  return {
    ...base,
    status: "done",
    issueCount: 0,
    severity: "ok",
    summary: "Not requested",
    details: { reason: "not_requested", signalType: "informational" },
  }
}

export function groupShouldRun(ids: readonly string[], include?: ReadonlySet<string>): boolean {
  if (!include) return true
  return ids.some((id) => include.has(id))
}

export function takeGroupResults(
  ids: readonly string[],
  include: ReadonlySet<string> | undefined,
  base: Record<string, ScanCheckResult>,
  executed: Map<string, ScanCheckResult>
): ScanCheckResult[] {
  const out: ScanCheckResult[] = []
  for (const id of ids) {
    const stub = base[id]
    if (!stub) continue
    if (include && !include.has(id)) {
      out.push(notRequestedCheck(stub))
      continue
    }
    const result = executed.get(id)
    if (result) out.push(result)
  }
  return out
}
