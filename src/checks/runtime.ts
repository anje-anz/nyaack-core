import type { ScanCheckResult, ScanRuntimeContext } from "../types"
import { emitFinishedChecks } from "./progress"
import { pageUrl } from "./utils"
import { judgeDeepReading, type DeepCheckVerdict } from "../deep-verdict"
import type { PlaywrightRuntimeArtifacts } from "../runtime/playwright-runtime"

type RuntimeOptions = {
  force: boolean
  deep?: boolean
}

const PLAYWRIGHT_CACHE_PREFIX = "runtime:playwright"
const BROWSER_MISSING_MESSAGE = "browser_not_available"

async function getPlaywrightArtifacts(ctx: ScanRuntimeContext) {
  const browser = ctx.browser ?? { kind: "none" }
  if (browser.kind === "none") throw new Error(BROWSER_MISSING_MESSAGE)
  const cacheKey = `${PLAYWRIGHT_CACHE_PREFIX}:${pageUrl(ctx)}`
  const cached = ctx.cache.get(cacheKey)
  if (cached) {
    return cached as PlaywrightRuntimeArtifacts
  }
  const { collectPlaywrightRuntimeArtifacts } = await import("../runtime/playwright-runtime")
  const artifacts = await collectPlaywrightRuntimeArtifacts(pageUrl(ctx), { browser })
  ctx.cache.set(cacheKey, artifacts)
  return artifacts
}

function applyVerdict(item: ScanCheckResult, verdict: DeepCheckVerdict): void {
  item.status = "done"
  item.issueCount = verdict.issueCount
  item.severity = verdict.severity
  item.summary = verdict.summary
  item.details = verdict.details
}

function buildSkippedForensicCheck(item: ScanCheckResult, reason: string): ScanCheckResult {
  item.status = "done"
  item.issueCount = 0
  item.severity = "ok"
  item.summary = "Not run: this check needs a deep scan"
  item.details = { reason }
  return item
}

function buildRuntimeTechnicalFailure(error: unknown): {
  reason: string
  signalType: "technical_failure"
  confidence: "low"
  error: string
  installHint?: string
} {
  const message = error instanceof Error ? error.message : "Unknown error"
  const lower = message.toLowerCase()
  if (
    message === BROWSER_MISSING_MESSAGE
    || (lower.includes("browsertype.launch")
      && (lower.includes("executable doesn't exist") || lower.includes("please run the following command") || lower.includes("is not found at")))
  ) {
    return {
      reason: "deep_flow_browser_missing",
      signalType: "technical_failure",
      confidence: "low",
      error: message,
      installHint: "No browser to open: use an installed Chrome or Edge, or run `npx playwright install chromium`.",
    }
  }
  if (lower.includes("timeout")) {
    return {
      reason: "deep_flow_runtime_timeout",
      signalType: "technical_failure",
      confidence: "low",
      error: message,
    }
  }
  return {
    reason: "deep_flow_fetch_failed",
    signalType: "technical_failure",
    confidence: "low",
    error: message,
  }
}

export async function runRuntimeBehaviorCheck(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>,
  checksSoFar: ScanCheckResult[],
  options: RuntimeOptions
): Promise<ScanCheckResult[]> {
  const item = { ...base.security_runtime_behavior }
  void checksSoFar

  if (!options.deep) {
    item.status = "done"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = "Browser behavior not read: it needs a deep scan"
    item.details = { reason: "runtime_behavior_skipped_not_deep", signalType: "informational" }
    return emitFinishedChecks(ctx, [item])
  }

  try {
    const artifacts = await getPlaywrightArtifacts(ctx)
    applyVerdict(item, judgeDeepReading(artifacts).checks.security_runtime_behavior)
  } catch (error) {
    item.status = "failed"
    item.issueCount = 1
    item.severity = "warning"
    item.summary = "Browser behavior unavailable"
    item.details = {
      reason: "runtime_fetch_failed",
      signalType: "technical_failure",
      error: error instanceof Error ? error.message : "Unknown error",
    }
  }

  return emitFinishedChecks(ctx, [item])
}

export async function runDeepRuntimeFlowCheck(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>,
  options: RuntimeOptions
): Promise<ScanCheckResult[]> {
  const item = { ...base.security_deep_flow_analysis }
  if (!options.deep) {
    item.status = "done"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = "deep was not requested"
    item.details = { reason: "deep_flow_skipped_not_requested" }
    return emitFinishedChecks(ctx, [item])
  }

  try {
    const runtimeArtifacts = await getPlaywrightArtifacts(ctx)
    applyVerdict(item, judgeDeepReading(runtimeArtifacts).checks.security_deep_flow_analysis)
    item.details = {
      ...item.details,
      runtimeProfiles: runtimeArtifacts.profiles.map((profile) => ({
        id: profile.id,
        initialUrl: profile.initialUrl,
        finalUrl: profile.finalUrl,
        title: profile.title,
        domSize: profile.domSize,
        documentStatus: profile.documentStatus,
        requestCount: profile.requests.length,
        responseCount: profile.responses.length,
        lateRedirect: profile.lateRedirect,
        externalHostCount: profile.externalHosts.length,
        scriptSignals: profile.scriptSignals,
        screenshots: {
          baselineSha256: profile.screenshots.baselineSha256,
          postLoadSha256: profile.screenshots.postLoadSha256,
          baselineBytes: profile.screenshots.baselineBytes,
          postLoadBytes: profile.screenshots.postLoadBytes,
        },
      })),
    }
  } catch (error) {
    const failure = buildRuntimeTechnicalFailure(error)
    item.status = "failed"
    item.issueCount = 1
    item.severity = "warning"
    item.summary = "deep could not read the page"
    item.details = {
      reason: failure.reason,
      signalType: failure.signalType,
      confidence: failure.confidence,
      error: failure.error,
      installHint: failure.installHint,
      evidence: [],
    }
  }

  return emitFinishedChecks(ctx, [item])
}

export async function runRuntimeForensicsChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>,
  options: RuntimeOptions
): Promise<ScanCheckResult[]> {
  const lateRedirectCheck = { ...base.security_runtime_late_redirect }
  const injectedScriptCheck = { ...base.security_runtime_injected_script }
  const supplyChainCheck = { ...base.security_runtime_supply_chain }

  if (!options.deep) {
    return emitFinishedChecks(ctx, [
      buildSkippedForensicCheck(lateRedirectCheck, "runtime_late_redirect_skipped_not_deep"),
      buildSkippedForensicCheck(injectedScriptCheck, "runtime_injected_script_skipped_not_deep"),
      buildSkippedForensicCheck(supplyChainCheck, "runtime_supply_chain_skipped_not_deep"),
    ])
  }

  try {
    const artifacts = await getPlaywrightArtifacts(ctx)
    const { checks } = judgeDeepReading(artifacts)
    applyVerdict(lateRedirectCheck, checks.security_runtime_late_redirect)
    applyVerdict(injectedScriptCheck, checks.security_runtime_injected_script)
    applyVerdict(supplyChainCheck, checks.security_runtime_supply_chain)
  } catch (error) {
    const failure = buildRuntimeTechnicalFailure(error)
    const errorDetails = {
      signalType: "technical_failure" as const,
      confidence: "low" as const,
      reason: failure.reason === "deep_flow_fetch_failed" ? "runtime_forensics_failed" : failure.reason,
      error: failure.error,
      installHint: failure.installHint,
      evidence: [],
    }
    lateRedirectCheck.status = "failed"
    lateRedirectCheck.issueCount = 1
    lateRedirectCheck.severity = "warning"
    lateRedirectCheck.summary = "Late redirects not read"
    lateRedirectCheck.details = errorDetails

    injectedScriptCheck.status = "failed"
    injectedScriptCheck.issueCount = 1
    injectedScriptCheck.severity = "warning"
    injectedScriptCheck.summary = "Page scripts not read"
    injectedScriptCheck.details = errorDetails

    supplyChainCheck.status = "failed"
    supplyChainCheck.issueCount = 1
    supplyChainCheck.severity = "warning"
    supplyChainCheck.summary = "Resource hosts not read"
    supplyChainCheck.details = errorDetails
  }

  return emitFinishedChecks(ctx, [lateRedirectCheck, injectedScriptCheck, supplyChainCheck])
}
