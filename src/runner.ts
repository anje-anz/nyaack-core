import { CHECK_DEFINITIONS } from "./checks"
import { DEEP_CORROBORATED_REASON } from "./deep-verdict"
import { groupShouldRun, takeGroupResults } from "./compile-selection"
import { withCheckStart } from "./checks/progress"
import { runContentChecks } from "./checks/content"
import { runDocumentQualityChecks } from "./checks/document-quality"
import { runPwaChecks } from "./checks/pwa"
import { runSitemapChecks } from "./checks/sitemap"
import { runDnsChecks } from "./checks/dns"
import { runEmailDnsChecks } from "./checks/email-dns"
import { runCtChecks } from "./checks/ct"
import type { PreviousCt } from "./ct-history"
import { runExposureChecks } from "./checks/exposure"
import { runJsSecretChecks } from "./checks/js-secrets"
import { runTakeoverChecks } from "./checks/takeover"
import { runHostingChecks } from "./checks/hosting"
import { runRedirectChecks } from "./checks/redirect"
import { runDeepRuntimeFlowCheck, runRuntimeBehaviorCheck, runRuntimeForensicsChecks } from "./checks/runtime"
import { runSecurityChecks } from "./checks/security"
import { runSslChecks } from "./checks/ssl"
import { runVantageCheck } from "./checks/vantage"
import { runStatusChecks } from "./checks/status"
import { runWhoisChecks } from "./checks/whois"
import { buildDecisionTrace, collectConsistencyAnomalies } from "./decision-trace"
import { readCachedFinalUrl } from "./http-cache"
import { compileAreaScore } from "./area-scores"
import { toUrl } from "./checks/utils"
import { withScanScope } from "./scan-scope"
import { normalizeTargetUrl } from "./validation"
import type {
  BrowserChoice,
  DnsSnapshot,
  DomainInfo,
  ScanMode,
  ScanCheckResult,
  ScanProgressEvent,
  ScanResult,
  ScanRuntimeContext,
} from "./types"

type ProgressReporter = (event: ScanProgressEvent) => void
type ScanRunOptions = {
  previousDnsSnapshot?: DnsSnapshot | null
  /** The two CT rows of the last scan, as stored. */
  previousCt?: PreviousCt | null
  scanMode?: ScanMode
  targetUrl?: string
  /** When set, groups with no overlap are not executed. Other checks stay as not_requested. */
  includeCheckIds?: ReadonlySet<string>
  /** The browser for deep and for pages behind a bot wall. Without it, none is opened. */
  browser?: BrowserChoice
  /** Stops the scan: it fails with the signal's reason, sends no more events and leaves no browser open. */
  signal?: AbortSignal
}

function normalizeScanMode(mode: ScanMode | undefined): ScanMode {
  if (mode === "passive" || mode === "hybrid" || mode === "deep") return mode
  return "hybrid"
}

function withDiagnosticDetails(check: ScanCheckResult): ScanCheckResult {
  const details = { ...(check.details ?? {}) }
  const errorMessage = typeof details.error === "string" ? details.error : null
  const possibleCauses: string[] = []
  const suggestedActions: string[] = []

  if (errorMessage?.includes("ENODATA")) {
    possibleCauses.push("The name may be a subdomain without its own nameservers.")
    suggestedActions.push("Ask the apex domain for its nameservers.")
  }
  if (errorMessage?.includes("timeout")) {
    possibleCauses.push("The network or the resolver was slow.")
    suggestedActions.push("Scan again in a few minutes.")
  }
  if (check.id.startsWith("whois_") && String(details.rdapStatus ?? "") === "404") {
    possibleCauses.push("RDAP has no data for this name.")
    suggestedActions.push("Look up the registrable domain, or the registry of this TLD.")
  }
  if (check.id === "redirect_meta_js" && check.issueCount > 0) {
    possibleCauses.push("Client-side routing in the page can look like a redirect.")
    suggestedActions.push("Check the HTTP redirect chain by hand.")
  }
  if (details.reason === "hosting_provider_unknown") {
    possibleCauses.push("The reverse DNS carries no known provider signature.")
    suggestedActions.push("Look up the ASN of the address.")
  }
  if (check.id === "security_cloaking_hijack" && String(details.reason ?? "") === "bot_only_external_redirect") {
    possibleCauses.push("Search engine bots are sent to a different host than browsers.")
    suggestedActions.push("Compare the redirect rules for bots and browsers, and remove the ones that differ.")
  }
  if (check.id === "security_seo_spam_signals" && check.issueCount > 0) {
    possibleCauses.push("The site may have been altered to carry SEO spam or hidden pages.")
    suggestedActions.push("Review files and plugins, and ask the host for a malware check.")
  }
  if (check.id === "security_web_risk" && String(details.reason ?? "") === "web_risk_hit") {
    possibleCauses.push("Google Web Risk links this URL to known threats.")
    suggestedActions.push("Take the site offline, find what was added, and clean it before reopening.")
  }
  if (check.id === "security_openphish" && String(details.reason ?? "").startsWith("openphish_")) {
    possibleCauses.push("The OpenPhish feed lists this URL or host.")
    suggestedActions.push("Confirm with another source before blocking the site.")
  }
  const reason = String(details.reason ?? "")
  if (reason.includes("bot_wall")) {
    possibleCauses.push("The site answered with a bot challenge page.")
    suggestedActions.push("HTML checks use a real browser when one is available. Plain HTTP reads stay behind the wall.")
  }

  if (possibleCauses.length > 0) {
    details.possibleCauses = possibleCauses
    details.suggestedActions = suggestedActions
  }
  if (errorMessage) {
    details.errorCode = errorMessage.split(" ")[0]
  }
  if (typeof details.signalType !== "string") {
    details.signalType =
      check.status === "failed"
        ? "technical_failure"
        : check.severity === "critical"
          ? "confirmed_risk"
          : check.severity === "warning"
            ? "suspicious_signal"
            : "informational"
  }
  if (typeof details.confidence !== "string") {
    details.confidence =
      details.signalType === "confirmed_risk"
        ? "high"
        : details.signalType === "suspicious_signal"
          ? "medium"
          : "low"
  }
  if (!Array.isArray(details.evidence)) {
    details.evidence = []
  }

  return { ...check, details }
}

function createBaseResults(): Record<string, ScanCheckResult> {
  return Object.fromEntries(
    CHECK_DEFINITIONS.map((definition) => [
      definition.id,
      {
        ...definition,
        status: "pending",
        issueCount: 0,
        severity: "ok",
        summary: "",
      } satisfies ScanCheckResult,
    ])
  )
}

export function deriveRuntimeSecurityStatus(checks: ScanCheckResult[]): ScanResult["runtimeSecurityStatus"] {
  const hasConfirmedRisk = checks.some((check) =>
    check.details?.signalType === "confirmed_risk" && (check.severity === "critical" || check.issueCount > 0)
  )
  const deepCorroborated = checks.some((check) => check.details?.reason === DEEP_CORROBORATED_REASON)
  if (hasConfirmedRisk || deepCorroborated) return "critical"

  const hasInvestigateSignal = checks.some((check) =>
    (check.details?.signalType === "suspicious_signal" || check.severity === "warning")
    && check.issueCount > 0
  )
  if (hasInvestigateSignal) return "investigate"
  return "clear"
}

export function buildDomainInfo(checks: ScanCheckResult[]): DomainInfo {
  const ip = String(checks.find((c) => c.id === "hosting_ip")?.details?.ip ?? "Unknown")
  const hostingProvider = String(checks.find((c) => c.id === "hosting_provider")?.details?.provider ?? "Unknown")
  const dnsProvider = String(checks.find((c) => c.id === "dns_provider")?.details?.provider ?? "Unknown")
  const platform = String(checks.find((c) => c.id === "hosting_platform")?.details?.platform ?? "Unknown")
  const platformConfidenceValue = checks.find((c) => c.id === "hosting_platform")?.details?.platformConfidence
  const platformConfidence =
    typeof platformConfidenceValue === "number"
      ? Number(platformConfidenceValue.toFixed(2))
      : null
  const managedLikelihoodRaw = String(
    checks.find((c) => c.id === "hosting_platform")?.details?.managedLikelihood ?? "unknown"
  )
  const managedLikelihood: DomainInfo["managedLikelihood"] =
    managedLikelihoodRaw === "high"
      ? "high"
      : managedLikelihoodRaw === "medium"
        ? "medium"
        : managedLikelihoodRaw === "low"
          ? "low"
          : "unknown"
  const architecture = String(
    checks.find((c) => c.id === "hosting_platform")?.details?.architecture ?? "static-or-unknown"
  )
  const managedSignals = Array.isArray(checks.find((c) => c.id === "hosting_platform")?.details?.signals)
    ? (checks.find((c) => c.id === "hosting_platform")?.details?.signals as string[])
    : []
  const serverSignature = [
    checks.find((c) => c.id === "hosting_platform")?.details?.serverHeader,
    checks.find((c) => c.id === "hosting_platform")?.details?.poweredByHeader,
  ]
    .filter((value) => typeof value === "string" && value !== "N/A")
    .join(" | ") || "N/A"
  const adProviders = Array.isArray(checks.find((c) => c.id === "security_tracker_signals")?.details?.providerLabels)
    ? (checks.find((c) => c.id === "security_tracker_signals")?.details?.providerLabels as string[])
    : []
  const registrar =
    String(checks.find((c) => c.id === "whois_registrar")?.details?.registrar ?? "")
    || "N/A"
  const whoisExpiry = checks.find((c) => c.id === "whois_expiry")?.details?.remainingDays
  const sslExpiry = checks.find((c) => c.id === "ssl_expiry")?.details?.remainingDays
  const domainRemaining = typeof whoisExpiry === "number" ? whoisExpiry : null
  const sslRemaining = typeof sslExpiry === "number" ? sslExpiry : -1
  const ssl: DomainInfo["ssl"] =
    sslRemaining < 0 ? "Invalid" : sslRemaining < 14 ? "Expiring" : "Valid"
  return {
    registrar,
    expires: domainRemaining !== null ? `${domainRemaining} days` : "Unknown",
    ip,
    ssl,
    platform,
    platformConfidence,
    managedLikelihood,
    managedSignals,
    hostingProvider,
    dnsProvider,
    architecture,
    serverSignature,
    adProviders,
    contentType: String(checks.find((c) => c.id === "hosting_platform")?.details?.contentType ?? "") || undefined,
  }
}

export function buildSecurityRecommendations(checks: ScanCheckResult[]): string[] {
  const recommendations: string[] = []

  const headers = checks.find((check) => check.id === "security_headers")
  const headerMissing = Array.isArray(headers?.details?.missingHeaders)
    ? (headers?.details?.missingHeaders as string[])
    : []
  if (headerMissing.length > 0) {
    recommendations.push("recommendation.headersHardening")
  }

  const cloaking = checks.find((check) => check.id === "security_cloaking_hijack")
  if (cloaking?.issueCount) {
    recommendations.push("recommendation.cloakingReview")
  } else if (cloaking?.status === "done") {
    recommendations.push("recommendation.cloakingVerified")
  }

  const formRisk = checks.find((check) => check.id === "security_form_risk")
  if (formRisk?.issueCount) {
    recommendations.push("recommendation.formActionReview")
  }

  const embedRisk = checks.find((check) => check.id === "security_embed_risk_profile")
  if (embedRisk?.issueCount) {
    recommendations.push("recommendation.embedAllowlist")
  }

  const seoSpam = checks.find((check) => check.id === "security_seo_spam_signals")
  if (seoSpam?.issueCount) {
    recommendations.push("recommendation.seoSpamReview")
  }
  const webRisk = checks.find((check) => check.id === "security_web_risk")
  if (webRisk?.issueCount) {
    recommendations.push("recommendation.webRiskEscalate")
  }
  const openPhish = checks.find((check) => check.id === "security_openphish")
  if (openPhish?.issueCount) {
    recommendations.push("recommendation.openPhishEscalate")
  }
  const threatConsensus = checks.find((check) => check.id === "security_threat_consensus")
  if (threatConsensus?.severity === "critical") {
    recommendations.push("recommendation.threatConsensusEscalate")
  } else if (threatConsensus?.severity === "warning") {
    recommendations.push("recommendation.threatConsensusWatch")
  }
  const emailAuth = checks.find((check) => check.id === "dns_txt_email_auth")
  if (emailAuth?.issueCount) {
    recommendations.push("recommendation.emailAuthHarden")
  }
  const caa = checks.find((check) => check.id === "dns_caa")
  if (caa?.issueCount) {
    recommendations.push("recommendation.caaAdd")
  }
  const dnssec = checks.find((check) => check.id === "dns_dnssec")
  if (dnssec?.issueCount) {
    recommendations.push("recommendation.dnssecEnable")
  }
  const takeover = checks.find((check) => check.id === "security_subdomain_takeover")
  if (takeover?.severity === "critical" || (takeover?.issueCount ?? 0) > 0) {
    recommendations.push("recommendation.takeoverRemove")
  }
  const jsSecrets = checks.find((check) => check.id === "security_js_secrets")
  if (jsSecrets?.issueCount) {
    recommendations.push("recommendation.jsSecretsRotate")
  }
  const exposed = checks.find((check) => check.id === "security_sensitive_file_exposure")
  if (exposed?.issueCount) {
    recommendations.push("recommendation.sensitiveFilesRemove")
  }
  const botWallUnresolved = checks.some(
    (check) =>
      String(check.details?.reason ?? "").includes("blocked_by_bot_wall")
      || String(check.details?.reason ?? "") === "bot_wall_unresolved"
  )
  if (botWallUnresolved) {
    recommendations.push("recommendation.botWallIncomplete")
  }
  const securityTxt = checks.find((check) => check.id === "security_security_txt")
  if (securityTxt?.issueCount) {
    recommendations.push("recommendation.securityTxtAdd")
  }

  const runtime = checks.find((check) => check.id === "security_runtime_behavior")
  if (runtime?.severity === "critical") {
    recommendations.push("recommendation.runtimeScriptAudit")
  }
  const deepRuntime = checks.find((check) => check.id === "security_deep_flow_analysis")
  if (deepRuntime?.issueCount) {
    recommendations.push("recommendation.deepRuntimeIncidentResponse")
  }
  const lateRedirect = checks.find((check) => check.id === "security_runtime_late_redirect")
  if (lateRedirect?.issueCount) {
    recommendations.push("recommendation.runtimeLateRedirectReview")
  }
  const injectedScript = checks.find((check) => check.id === "security_runtime_injected_script")
  if (injectedScript?.issueCount) {
    const recKey = injectedScript.details?.recommendationKey
    recommendations.push(
      typeof recKey === "string" && recKey.startsWith("recommendation.")
        ? recKey
        : "recommendation.runtimeScriptSignalsReview"
    )
  }
  const supplyChain = checks.find((check) => check.id === "security_runtime_supply_chain")
  if (supplyChain?.issueCount) {
    recommendations.push("recommendation.runtimeSupplyChainReview")
  }
  if (collectConsistencyAnomalies(checks).length > 0) {
    recommendations.push("recommendation.consistencyReview")
  }

  const sslExpiry = checks.find((check) => check.id === "ssl_expiry")
  if (
    typeof sslExpiry?.details?.remainingDays === "number"
    && sslExpiry.details.remainingDays < 21
  ) {
    recommendations.push("recommendation.sslRenewal")
  }

  if (recommendations.length === 0) {
    recommendations.push("recommendation.keepMonitoring")
  }

  return recommendations.slice(0, 8)
}

function eventFor(type: ScanProgressEvent["type"], payload: Record<string, unknown>): ScanProgressEvent {
  return { type, payload }
}

export function runDomainScan(
  domain: string,
  report?: ProgressReporter,
  options?: ScanRunOptions
): Promise<ScanResult> {
  const signal = options?.signal
  const reportWhileRunning: ProgressReporter | undefined = report && ((event) => {
    if (!signal?.aborted) report(event)
  })
  return withScanScope(signal, () => compileDomain(domain, reportWhileRunning, options))
}

async function compileDomain(
  domain: string,
  report?: ProgressReporter,
  options?: ScanRunOptions
): Promise<ScanResult> {
  const base = createBaseResults()
  const scanMode: ScanMode = normalizeScanMode(options?.scanMode)
  const hostname = domain.trim().toLowerCase()
  const targetUrl = options?.targetUrl || normalizeTargetUrl(hostname) || toUrl(hostname)
  const ctx: ScanRuntimeContext = {
    domain: hostname,
    hostname,
    targetUrl,
    startedAt: Date.now(),
    cache: new Map<string, unknown>(),
    scanMode,
    browser: options?.browser ?? { kind: "none" },
    includeWebRisk: scanMode !== "passive",
    includeCt: scanMode !== "passive",
    includeSitemap: scanMode !== "passive",
    onCheckStarted: (id) =>
      report?.(
        eventFor("check_started", {
          id,
          domain,
          definition: base[id],
        })
      ),
    onCheckFinished: (result) => report?.(eventFor("check_finished", { result })),
    onCheckProgress: (id, detail) => report?.(eventFor("check_progress", { id, detail })),
  }
  if (options?.previousDnsSnapshot) {
    ctx.cache.set("dns.previousSnapshot", options.previousDnsSnapshot)
  }
  if (options?.previousCt) ctx.cache.set("ct.previous", options.previousCt)

  const includeCheckIds = options?.includeCheckIds
  const runGroup = async (
    ids: string[],
    runner: (ctx: ScanRuntimeContext, base: Record<string, ScanCheckResult>) => Promise<ScanCheckResult[]>,
    results: ScanCheckResult[]
  ) => {
    options?.signal?.throwIfAborted()
    if (!groupShouldRun(ids, includeCheckIds)) {
      results.push(...takeGroupResults(ids, includeCheckIds, base, new Map()))
      return
    }
    const trackedBase = withCheckStart(ctx, base)
    const groupResults = await runner(ctx, trackedBase)
    const byId = new Map(groupResults.map((result) => [result.id, result]))
    results.push(...takeGroupResults(ids, includeCheckIds, base, byId))
  }

  const checks: ScanCheckResult[] = []
  // CT waits on slow public services, so it runs beside the other checks. Takeover reads the CT hosts.
  const ctWork = (async () => {
    const own: ScanCheckResult[] = []
    await runGroup(["dns_ct_subdomains", "dns_ct_watch"], runCtChecks, own)
    await runGroup(["security_subdomain_takeover"], runTakeoverChecks, own)
    return own
  })()
  ctWork.catch(() => undefined)
  try {
    await runGroup(
      ["dns_a_record", "dns_nameserver", "dns_history_compare", "dns_provider"],
      runDnsChecks,
      checks
    )
    await runGroup(
      ["dns_txt_email_auth", "dns_mx", "dns_mta_sts", "dns_caa", "dns_dnssec", "dnssec_validation"],
      runEmailDnsChecks,
      checks
    )
    const ctPosition = checks.length
    await runGroup(["whois_registrar", "whois_expiry", "whois_rdap_created", "whois_rdap_lock"], runWhoisChecks, checks)
    await runGroup(
      ["ssl_validity", "ssl_expiry", "ssl_issuer", "ssl_mismatch", "ssl_chain", "ssl_key", "ssl_protocol", "ssl_ocsp_staple", "ssl_ct_proof"],
      runSslChecks,
      checks
    )
    await runGroup(["host_vantage"], runVantageCheck, checks)
    await runGroup(
      ["redirect_chain", "redirect_external", "redirect_meta_js", "security_cloaking_hijack"],
      runRedirectChecks,
      checks
    )
    await runGroup(["hosting_ip", "hosting_provider", "hosting_platform", "hosting_geolocation"], runHostingChecks, checks)
    await runGroup(["content_hash"], runContentChecks, checks)
    await runGroup(["content_sitemap_inventory"], runSitemapChecks, checks)
    await runGroup(["status_code", "status_response_time"], runStatusChecks, checks)
    await runGroup(
      [
        "security_headers",
        "security_embed_inventory",
        "security_payment_surface",
        "security_embed_risk_profile",
        "security_tracker_signals",
        "security_form_risk",
        "security_download_risk",
        "security_cookie_flags",
        "security_phishing",
        "security_reputation",
        "security_web_risk",
        "security_openphish",
        "security_threat_consensus",
        "security_seo_spam_signals",
        "security_content_signals",
      ],
      runSecurityChecks,
      checks
    )
    await runGroup(
      [
        "security_hsts_quality",
        "security_csp_quality",
        "security_cors_quality",
        "security_sri",
        "security_mixed_content",
        "security_permissions_policy",
        "security_coop",
        "security_corp",
      ],
      runDocumentQualityChecks,
      checks
    )
    await runGroup(
      ["security_sensitive_file_exposure", "security_security_txt"],
      runExposureChecks,
      checks
    )
    await runGroup(["security_js_secrets"], runJsSecretChecks, checks)
    await runGroup(
      ["security_runtime_behavior"],
      (innerCtx, innerBase) =>
        runRuntimeBehaviorCheck(
          innerCtx,
          innerBase,
          checks,
          { force: scanMode === "deep", deep: scanMode === "deep" }
        ),
      checks
    )
    await runGroup(
      ["security_deep_flow_analysis"],
      (innerCtx, innerBase) =>
        runDeepRuntimeFlowCheck(innerCtx, innerBase, {
          force: scanMode === "deep",
          deep: scanMode === "deep",
        }),
      checks
    )
    await runGroup(
      ["security_runtime_late_redirect", "security_runtime_injected_script", "security_runtime_supply_chain"],
      (innerCtx, innerBase) =>
        runRuntimeForensicsChecks(innerCtx, innerBase, {
          force: scanMode === "deep",
          deep: scanMode === "deep",
        }),
      checks
    )
    await runGroup(["content_web_manifest"], runPwaChecks, checks)
    checks.splice(ctPosition, 0, ...(await ctWork))
  } catch (error) {
    report?.(
      eventFor("scan_failed", {
        message: error instanceof Error ? error.message : "Unknown scan error",
      })
    )
    throw error
  }

  const totalIssues = checks.reduce((acc, check) => acc + check.issueCount, 0)
  const criticalIssues = checks
    .filter((check) => check.severity === "critical")
    .reduce((acc, check) => acc + check.issueCount, 0)
  const warningIssues = checks
    .filter((check) => check.severity === "warning")
    .reduce((acc, check) => acc + check.issueCount, 0)

  const checksWithDiagnostics = checks.map(withDiagnosticDetails)
  const decisionTrace = buildDecisionTrace({
    checks: checksWithDiagnostics,
    requestedUrl: targetUrl,
    readUrl: readCachedFinalUrl(ctx),
    scanMode,
  })
  const areas = compileAreaScore(checksWithDiagnostics)
  const result: ScanResult = {
    domain: hostname,
    hostname,
    targetUrl,
    scanMode,
    decisionTrace,
    checks: checksWithDiagnostics,
    trustScore: areas.score ?? 0,
    riskLevel: areas.risk ?? "SAFE",
    areaScores: areas.areas,
    scoreScale: areas.scale,
    runtimeSecurityStatus: deriveRuntimeSecurityStatus(checksWithDiagnostics),
    qualityPipelineStatus: "ci_governance_only",
    domainInfo: buildDomainInfo(checksWithDiagnostics),
    securityRecommendations: buildSecurityRecommendations(checksWithDiagnostics),
    totals: { totalIssues, criticalIssues, warningIssues },
  }

  report?.(eventFor("scan_completed", { result }))
  return result
}
