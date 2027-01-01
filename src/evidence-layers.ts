import type { ScanCheckResult } from "./types"

export type EvidenceLayer = "fact" | "hypothesis" | "hygiene"

const LAYER_BY_CHECK_ID: Record<string, EvidenceLayer> = {
  dns_a_record: "fact",
  dnssec_validation: "fact",
  ssl_validity: "fact",
  ssl_expiry: "fact",
  ssl_mismatch: "fact",
  ssl_chain: "fact",
  ssl_key: "fact",
  ssl_protocol: "hygiene",
  ssl_ocsp_staple: "hygiene",
  ssl_ct_proof: "fact",
  redirect_chain: "fact",
  redirect_external: "fact",
  security_cloaking_hijack: "fact",
  security_sensitive_file_exposure: "fact",
  security_js_secrets: "fact",
  security_web_risk: "fact",
  security_openphish: "fact",
  security_threat_consensus: "fact",
  security_subdomain_takeover: "fact",

  dns_history_compare: "hypothesis",
  host_vantage: "hypothesis",
  redirect_meta_js: "hypothesis",
  security_embed_risk_profile: "hypothesis",
  security_form_risk: "hypothesis",
  security_download_risk: "hypothesis",
  security_runtime_behavior: "hypothesis",
  security_deep_flow_analysis: "hypothesis",
  security_runtime_late_redirect: "hypothesis",
  security_runtime_injected_script: "hypothesis",
  security_runtime_supply_chain: "hypothesis",
  security_phishing: "hypothesis",
  security_seo_spam_signals: "hypothesis",
  security_content_signals: "hypothesis",
  security_reputation: "hypothesis",

  dns_nameserver: "hygiene",
  dns_provider: "hygiene",
  dns_txt_email_auth: "hygiene",
  dns_mx: "hygiene",
  dns_caa: "hygiene",
  dns_dnssec: "hygiene",
  dns_ct_subdomains: "hygiene",
  dns_ct_watch: "fact",
  whois_registrar: "hygiene",
  whois_expiry: "hygiene",
  ssl_issuer: "hygiene",
  hosting_ip: "hygiene",
  hosting_provider: "hygiene",
  hosting_platform: "hygiene",
  hosting_geolocation: "hygiene",
  security_headers: "hygiene",
  security_hsts_quality: "hygiene",
  security_csp_quality: "hygiene",
  security_cors_quality: "hygiene",
  security_sri: "hygiene",
  dns_mta_sts: "hygiene",
  whois_rdap_created: "hygiene",
  whois_rdap_lock: "hygiene",
  security_embed_inventory: "hygiene",
  security_payment_surface: "fact",
  security_tracker_signals: "hygiene",
  security_cookie_flags: "hygiene",
  security_mixed_content: "hygiene",
  security_permissions_policy: "hygiene",
  security_coop: "hygiene",
  security_corp: "hygiene",
  security_security_txt: "hygiene",
  content_hash: "hygiene",
  content_sitemap_inventory: "hygiene",
  content_web_manifest: "hygiene",
  status_code: "hygiene",
  status_response_time: "hygiene",
}

export function evidenceLayerForCheck(
  check: Pick<ScanCheckResult, "id"> & { details?: ScanCheckResult["details"] }
): EvidenceLayer {
  if (check.id === "security_payment_surface" && check.details?.reason === "payment_checkout_ambiguous") {
    return "hypothesis"
  }
  return LAYER_BY_CHECK_ID[check.id] ?? "hygiene"
}
