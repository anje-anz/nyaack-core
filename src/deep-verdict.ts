import {
  RUNTIME_DYNAMIC_IMPORT_THRESHOLD,
  RUNTIME_INLINE_SCRIPT_THRESHOLD,
  type RuntimeScriptSignals,
} from "./runtime-script-signals"
import type { ScanCheckResult, ScanResult } from "./types"
import { extractApexDomain } from "./validation"

export const DEEP_FLOW_CHECK_IDS = [
  "security_runtime_behavior",
  "security_deep_flow_analysis",
  "security_runtime_late_redirect",
  "security_runtime_injected_script",
  "security_runtime_supply_chain",
] as const

export type DeepCheckId = (typeof DEEP_FLOW_CHECK_IDS)[number]

export const DEEP_CORROBORATED_REASON = "deep_flow_corroborated"

const EXTERNAL_HOST_NOTE = 20

/** What one browser profile saw. The collector records it, the verdict reads it. */
export type DeepProfileObservation = {
  id: string
  initialUrl: string
  finalUrl: string
  title: string
  /** Status of the last main document. Null when it was not recorded. */
  documentStatus: number | null
  botWallKind: string | null
  botWallResolved: boolean
  externalHosts: string[]
  errorResponseCount: number
  scriptSignals: RuntimeScriptSignals
  serviceWorkerRegistrationCount: number | null
  behaviorSignals?: { dialogCount: number; popupCount: number; windowOpenCount: number }
}

export type DeepObservation = {
  checkedUrl: string
  profiles: DeepProfileObservation[]
}

/** Facts that need a look. Each one is counted once, however many profiles saw it. */
export type DeepSignal =
  | "runtime_eval_like"
  | "runtime_shared_host_dependency"
  | "runtime_cross_site_late_redirect"
  | "runtime_profile_site_divergence"

/** Facts worth recording that say nothing against the site. */
export type DeepNote =
  | "runtime_bot_wall_unresolved"
  | "runtime_document_error"
  | "runtime_error_responses"
  | "runtime_external_host_spike"
  | "runtime_inline_script_peak"
  | "runtime_dynamic_import_peak"
  | "runtime_decode_calls"
  | "runtime_same_site_late_redirect"
  | "runtime_profile_title_divergence"

export type DeepCheckVerdict = Pick<ScanCheckResult, "issueCount" | "severity" | "summary"> & {
  details: Record<string, unknown>
}

export type DeepVerdict = {
  checks: Record<DeepCheckId, DeepCheckVerdict>
  signals: DeepSignal[]
  notes: DeepNote[]
  runtimeSecurityStatus: ScanResult["runtimeSecurityStatus"]
}

// Anyone can publish here, so the operator of the host is not the operator of the code.
const SHARED_CODE_HOST = /(^|\.)(raw\.githubusercontent\.com|pastebin\.com|ngrok\.(io|app|dev)|ngrok-free\.(app|dev)|workers\.dev|pages\.dev)$/

// One label below these belongs to one customer: a.pages.dev and b.pages.dev are two sites.
const SHARED_SUFFIX = /\.(pages\.dev|workers\.dev|vercel\.app|netlify\.app|github\.io|web\.app|firebaseapp\.com|herokuapp\.com|blogspot\.com|myshopify\.com|azurewebsites\.net|cloudfront\.net|ngrok\.(?:io|app|dev)|ngrok-free\.(?:app|dev))$/
const COUNTRY_SECOND_LEVEL = /\.(?:co|com|net|org|gov|edu|ac|or|ne|go)\.[a-z]{2}$/

function hostOf(url: string): string | null {
  try {
    const parsed = new URL(url)
    return parsed.protocol === "http:" || parsed.protocol === "https:" ? parsed.hostname.toLowerCase() : null
  } catch {
    return null
  }
}

export function siteOfHost(host: string): string {
  const suffix = SHARED_SUFFIX.exec(host)?.[0] ?? COUNTRY_SECOND_LEVEL.exec(host)?.[0]
  if (!suffix) return extractApexDomain(host)
  return `${host.slice(0, -suffix.length).split(".").pop() ?? ""}${suffix}`
}

function siteOf(url: string): string | null {
  const host = hostOf(url)
  return host ? siteOfHost(host) : null
}

function changesSite(from: string, to: string): boolean {
  const left = siteOf(from)
  const right = siteOf(to)
  return left !== null && right !== null && left !== right
}

function documentAnswered(profile: DeepProfileObservation): boolean {
  return profile.documentStatus === null || profile.documentStatus < 400
}

function peak(values: number[]): number {
  return Math.max(0, ...values)
}

function clean(summary: string, reason: string, details: Record<string, unknown> = {}): DeepCheckVerdict {
  return {
    issueCount: 0,
    severity: "ok",
    summary,
    details: { reason, signalType: "informational", confidence: "low", evidence: [], ...details },
  }
}

function review(summary: string, reason: string, details: Record<string, unknown>): DeepCheckVerdict {
  return {
    issueCount: 1,
    severity: "warning",
    summary,
    details: { reason, signalType: "suspicious_signal", confidence: "medium", ...details },
  }
}

function unread(profiles: DeepProfileObservation[]): DeepCheckVerdict {
  const wall = profiles.find((profile) => !profile.botWallResolved)
  if (wall) {
    return clean("deep was stopped by a bot wall", "deep_flow_blocked_by_bot_wall", {
      botWall: wall.botWallKind,
      botWallResolved: false,
    })
  }
  return clean("deep could not read the page", "deep_flow_fetch_failed", { signalType: "technical_failure" })
}

function judgeBehavior(profiles: DeepProfileObservation[], pageRead: boolean): DeepCheckVerdict | null {
  const measured = profiles.filter((profile) => profile.behaviorSignals)
  const total = (pick: (signals: NonNullable<DeepProfileObservation["behaviorSignals"]>) => number) =>
    measured.reduce((sum, profile) => sum + (profile.behaviorSignals ? pick(profile.behaviorSignals) : 0), 0)
  const counts = {
    dialogCount: total((signals) => signals.dialogCount),
    popupCount: total((signals) => signals.popupCount),
    windowOpenCount: total((signals) => signals.windowOpenCount),
    serviceWorkerRegistrationCount: measured.reduce(
      (sum, profile) => sum + (profile.serviceWorkerRegistrationCount ?? 0),
      0
    ),
    source: "playwright_runtime",
  }
  if (counts.dialogCount + counts.popupCount + counts.windowOpenCount > 0) {
    return review(
      `In the browser: dialog ${counts.dialogCount}, popup ${counts.popupCount}, window.open ${counts.windowOpenCount}`,
      "runtime_behavior_observed",
      counts
    )
  }
  if (!pageRead) return null
  if (measured.length === 0) {
    return clean("Browser behavior not read", "runtime_behavior_unread", { signalType: "technical_failure" })
  }
  return clean("No dialog, popup or window.open seen", "runtime_behavior_clean", counts)
}

/**
 * The one judgement of a deep reading, for the site and for a local run.
 * One signal is something to check. Critical needs two different ones: three profiles
 * open the same page, so seeing a fact three times does not corroborate it.
 */
export function judgeDeepReading(observation: DeepObservation): DeepVerdict {
  const { profiles } = observation
  const opened = profiles.filter((profile) => profile.botWallResolved)
  const answered = opened.filter(documentAnswered)
  const pageRead = answered.length > 0

  const lateRedirects = opened
    .filter((profile) => profile.initialUrl !== profile.finalUrl)
    .map((profile) => ({
      id: profile.id,
      from: profile.initialUrl,
      to: profile.finalUrl,
      crossSite: changesSite(profile.initialUrl, profile.finalUrl),
    }))
  const crossSite = lateRedirects.filter((item) => item.crossSite)

  const evalProfiles = opened
    .filter((profile) => profile.scriptSignals.evalLikeCount > 0)
    .map((profile) => ({ id: profile.id, scriptSignals: profile.scriptSignals }))
  const scriptPeak = {
    evalLikeCount: peak(opened.map((profile) => profile.scriptSignals.evalLikeCount)),
    decodeCount: peak(opened.map((profile) => profile.scriptSignals.decodeCount ?? 0)),
    dynamicImportCount: peak(opened.map((profile) => profile.scriptSignals.dynamicImportCount)),
    inlineScriptCount: peak(opened.map((profile) => profile.scriptSignals.inlineScriptCount)),
  }

  // A host the page itself landed on is a destination, already told by the redirect, not a dependency.
  const pageSites = new Set(
    [observation.checkedUrl, ...profiles.flatMap((profile) => [profile.initialUrl, profile.finalUrl])]
      .map(siteOf)
      .filter((site): site is string => site !== null)
  )
  const sharedHostProfiles = opened
    .map((profile) => ({
      id: profile.id,
      suspiciousHosts: [...new Set(profile.externalHosts)].filter(
        (host) => SHARED_CODE_HOST.test(host) && !pageSites.has(siteOfHost(host))
      ),
    }))
    .filter((profile) => profile.suspiciousHosts.length > 0)
  const sharedHosts = [...new Set(sharedHostProfiles.flatMap((profile) => profile.suspiciousHosts))]

  // Compared where the server sent each profile. A split made later by the page is the late redirect above.
  const human = answered.find((profile) => profile.id === "human_desktop")
  const divergent = human
    ? answered
        .filter((profile) => profile !== human && changesSite(human.initialUrl, profile.initialUrl))
        .map((profile) => ({ id: profile.id, humanUrl: human.initialUrl, profileUrl: profile.initialUrl }))
    : []

  const signals: DeepSignal[] = []
  if (evalProfiles.length > 0) signals.push("runtime_eval_like")
  if (sharedHosts.length > 0) signals.push("runtime_shared_host_dependency")
  if (crossSite.length > 0) signals.push("runtime_cross_site_late_redirect")
  if (divergent.length > 0) signals.push("runtime_profile_site_divergence")

  const notes: DeepNote[] = []
  if (opened.length < profiles.length) notes.push("runtime_bot_wall_unresolved")
  if (answered.length < opened.length) notes.push("runtime_document_error")
  if (opened.some((profile) => profile.errorResponseCount > 0)) notes.push("runtime_error_responses")
  if (opened.some((profile) => profile.externalHosts.length > EXTERNAL_HOST_NOTE)) notes.push("runtime_external_host_spike")
  if (scriptPeak.inlineScriptCount >= RUNTIME_INLINE_SCRIPT_THRESHOLD) notes.push("runtime_inline_script_peak")
  if (scriptPeak.dynamicImportCount >= RUNTIME_DYNAMIC_IMPORT_THRESHOLD) notes.push("runtime_dynamic_import_peak")
  if (scriptPeak.decodeCount > 0) notes.push("runtime_decode_calls")
  if (lateRedirects.length > crossSite.length) notes.push("runtime_same_site_late_redirect")
  if (new Set(answered.map((profile) => profile.title)).size > 1) notes.push("runtime_profile_title_divergence")

  const notRead = pageRead ? null : unread(profiles)

  const lateRedirect =
    crossSite.length > 0
      ? review("After loading, the page goes to another site", "runtime_late_redirect_detected", {
          profiles: crossSite,
          evidence: crossSite.map((item) => ({ kind: "late_redirect", value: `${item.from} -> ${item.to}`, source: item.id })),
        })
      : notRead
        ?? clean("No redirect to another site after loading", "runtime_late_redirect_clean", {
          profiles: lateRedirects,
        })

  const injectedScript =
    evalProfiles.length > 0
      ? review(`eval or new Function in the page scripts: ${scriptPeak.evalLikeCount}`, "runtime_injected_script_detected", {
          profiles: evalProfiles,
          peak: scriptPeak,
          recommendationKey: "recommendation.runtimeScriptSignalsReview",
          possibleCauses: ["A script written in the page turns text into code with eval or new Function."],
          suggestedActions: ["Find the script in the page, then check who put it there and what it runs."],
          evidence: evalProfiles.map((profile) => ({
            kind: "script_injection_signal",
            value: JSON.stringify(profile.scriptSignals),
            source: profile.id,
          })),
        })
      : notRead
        ?? clean("No eval or new Function in the page scripts", "runtime_injected_script_clean", { peak: scriptPeak })

  const supplyChain =
    sharedHosts.length > 0
      ? review(`Resources from hosts where anyone can publish: ${sharedHosts.join(", ")}`, "runtime_supply_chain_suspect", {
          profiles: sharedHostProfiles,
          suspiciousHosts: sharedHosts,
          evidence: sharedHosts.map((host) => ({
            kind: "supply_chain_host",
            value: host,
            source: sharedHostProfiles.find((profile) => profile.suspiciousHosts.includes(host))?.id,
          })),
        })
      : notRead ?? clean("No resource from hosts where anyone can publish", "runtime_supply_chain_clean")

  const flowDetails = {
    runtimeSuspiciousSignals: signals,
    runtimeNotes: notes,
    scriptPeak,
    profileDivergence: divergent,
    evidence: signals.map((signal) => ({ kind: "runtime_signal", value: signal, source: "playwright_runtime" })),
  }
  let flow: DeepCheckVerdict
  if (signals.length >= 2) {
    flow = {
      ...review(`${signals.length} different signals in the same reading`, DEEP_CORROBORATED_REASON, {
        ...flowDetails,
        confidence: "high",
      }),
      severity: "critical",
    }
  } else if (divergent.length > 0) {
    flow = review("The site sends different profiles to different sites", "deep_flow_suspicious", flowDetails)
  } else if (signals.length === 1) {
    flow = clean("One signal, already counted in its own row", "deep_flow_one_signal", flowDetails)
  } else if (notRead) {
    flow = { ...notRead, details: { ...notRead.details, runtimeNotes: notes } }
  } else {
    flow = clean("No signal to check in the browser", "deep_flow_clean", flowDetails)
  }

  const checks: DeepVerdict["checks"] = {
    security_runtime_behavior: judgeBehavior(opened, pageRead) ?? unread(profiles),
    security_deep_flow_analysis: flow,
    security_runtime_late_redirect: lateRedirect,
    security_runtime_injected_script: injectedScript,
    security_runtime_supply_chain: supplyChain,
  }

  return {
    checks,
    signals,
    notes,
    runtimeSecurityStatus:
      signals.length >= 2
        ? "critical"
        : Object.values(checks).some((check) => check.issueCount > 0)
          ? "investigate"
          : "clear",
  }
}
