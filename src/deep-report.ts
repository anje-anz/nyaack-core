import { CHECK_DEFINITIONS } from "./checks"
import {
  DEEP_FLOW_CHECK_IDS,
  judgeDeepReading,
  type DeepNote,
  type DeepObservation,
  type DeepProfileObservation,
  type DeepSignal,
} from "./deep-verdict"
import type { RuntimeScriptSignals } from "./runtime-script-signals"
import type { ScanCheckResult, ScanResult } from "./types"

export { DEEP_FLOW_CHECK_IDS }

export type DeepArtifactRecord = {
  artifact_type?: string
  summary?: string
  payload?: unknown
}

export type DeepScreenshotView = {
  profile: string
  stage: "baseline" | "post_load"
  url: string
}

export type DeepProfileView = {
  id: string
  initialUrl: string
  finalUrl: string
  title: string
  requestCount: number
  responseCount: number
  lateRedirect: boolean
}

export type DeepReportView = {
  checks: ScanCheckResult[]
  screenshots: DeepScreenshotView[]
  profiles: DeepProfileView[]
  suspiciousSignals: DeepSignal[]
  notes: DeepNote[]
  runtimeSecurityStatus: ScanResult["runtimeSecurityStatus"]
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null
  return value as Record<string, unknown>
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : []
}

function asString(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback
}

function asNumber(value: unknown, fallback = 0): number {
  return typeof value === "number" && Number.isFinite(value) ? value : fallback
}

function asBoolean(value: unknown): boolean {
  return value === true
}

function findPayload(artifacts: DeepArtifactRecord[], type: string): unknown {
  return artifacts.find((item) => item.artifact_type === type)?.payload
}

export function screenshotViewsFromPayload(payload: unknown): DeepScreenshotView[] {
  const record = asRecord(payload)
  return asArray(record?.uploadedProfiles).flatMap((entry) => {
    const item = asRecord(entry)
    if (!item) return []
    const profile = asString(item.profile, "unknown")
    const views: DeepScreenshotView[] = []
    const slots: Array<{ stage: DeepScreenshotView["stage"]; value: unknown }> = [
      { stage: "baseline", value: item.baseline },
      { stage: "post_load", value: item.postLoad ?? item.post_load },
    ]
    for (const { stage, value } of slots) {
      const url = asString(asRecord(value)?.publicUrl)
      if (url) views.push({ profile, stage, url })
    }
    return views
  })
}

export function firstWatchThumbUrl(payload: unknown): string | null {
  const views = screenshotViewsFromPayload(payload)
  return views.find((view) => view.stage === "post_load")?.url ?? views[0]?.url ?? null
}

export type WatchThumbTarget = {
  bucket: string
  path: string
}

export function firstWatchThumbTarget(payload: unknown): WatchThumbTarget | null {
  const record = asRecord(payload)
  const bucket = asString(record?.bucket, "runtime-artifacts") || "runtime-artifacts"
  const profiles = asArray(record?.uploadedProfiles)
  const pathFor = (stage: "post_load" | "baseline"): string | null => {
    for (const entry of profiles) {
      const item = asRecord(entry)
      if (!item) continue
      const slot = asRecord(stage === "post_load" ? (item.postLoad ?? item.post_load) : item.baseline)
      const path = asString(slot?.storagePath)
      if (path) return path
    }
    return null
  }
  const path = pathFor("post_load") ?? pathFor("baseline")
  return path ? { bucket, path } : null
}

function hostOf(url: string): string | null {
  try {
    return new URL(url).hostname.toLowerCase()
  } catch {
    return null
  }
}

function scriptSignalsFrom(value: unknown): RuntimeScriptSignals {
  const record = asRecord(value)
  return {
    evalLikeCount: asNumber(record?.evalLikeCount),
    decodeCount: asNumber(record?.decodeCount),
    dynamicImportCount: asNumber(record?.dynamicImportCount),
    inlineScriptCount: asNumber(record?.inlineScriptCount),
  }
}

/** Rebuilds what the worker saw. Older artifacts lack hosts and statuses, so the network trace fills them. */
function observationFrom(graph: Record<string, unknown> | null, network: unknown): DeepObservation {
  const traces = new Map(
    asArray(network).flatMap((entry) => {
      const record = asRecord(entry)
      return record ? [[asString(record.id, "unknown"), record] as const] : []
    })
  )
  const checkedUrl = asString(graph?.checkedUrl)
  const checkedHost = hostOf(checkedUrl)
  const profiles = asArray(graph?.profiles).flatMap((entry): DeepProfileObservation[] => {
    const record = asRecord(entry)
    if (!record) return []
    const id = asString(record.id, "unknown")
    const trace = traces.get(id)
    const statuses = asArray(trace?.responses).map((item) => asNumber(asRecord(item)?.status))
    const requested = asArray(trace?.requests)
      .map((item) => hostOf(asString(asRecord(item)?.url)))
      .filter((host): host is string => host !== null && host !== checkedHost && !host.endsWith(`.${checkedHost}`))
    const behavior = asRecord(record.behaviorSignals)
    return [{
      id,
      initialUrl: asString(record.initialUrl),
      finalUrl: asString(record.finalUrl),
      title: asString(record.title),
      documentStatus: typeof record.documentStatus === "number" ? record.documentStatus : null,
      botWallKind: asString(record.botWallKind) || null,
      botWallResolved: record.botWallResolved !== false,
      externalHosts: Array.isArray(record.externalHosts)
        ? record.externalHosts.filter((host): host is string => typeof host === "string")
        : [...new Set(requested)],
      errorResponseCount: asNumber(record.errorResponseCount, statuses.filter((status) => status >= 400).length),
      scriptSignals: scriptSignalsFrom(record.scriptSignals),
      serviceWorkerRegistrationCount:
        typeof record.serviceWorkerRegistrationCount === "number" ? record.serviceWorkerRegistrationCount : null,
      behaviorSignals: behavior
        ? {
            dialogCount: asNumber(behavior.dialogCount),
            popupCount: asNumber(behavior.popupCount),
            windowOpenCount: asNumber(behavior.windowOpenCount),
          }
        : undefined,
    }]
  })
  return { checkedUrl, profiles }
}

export function mergeDeepFlowChecks(
  current: ScanCheckResult[],
  flowChecks: ScanCheckResult[]
): ScanCheckResult[] {
  const byId = new Map(flowChecks.map((check) => [check.id, check]))
  const replaced = current.map((check) => byId.get(check.id) ?? check)
  const known = new Set(replaced.map((check) => check.id))
  for (const check of flowChecks) {
    if (!known.has(check.id)) replaced.push(check)
  }
  return replaced
}

export function buildDeepReport(artifacts: DeepArtifactRecord[]): DeepReportView {
  const graph = asRecord(findPayload(artifacts, "script_graph"))
  const verdict = judgeDeepReading(observationFrom(graph, findPayload(artifacts, "network_trace")))

  const profiles: DeepProfileView[] = asArray(graph?.profiles).flatMap((entry) => {
    const record = asRecord(entry)
    if (!record) return []
    return [{
      id: asString(record.id, "unknown"),
      initialUrl: asString(record.initialUrl),
      finalUrl: asString(record.finalUrl),
      title: asString(record.title),
      requestCount: asNumber(record.requestCount),
      responseCount: asNumber(record.responseCount),
      lateRedirect: asBoolean(record.lateRedirect),
    }]
  })

  const checks = DEEP_FLOW_CHECK_IDS.map((id): ScanCheckResult => {
    const definition = CHECK_DEFINITIONS.find((item) => item.id === id)
    if (!definition) throw new Error(`Missing check definition: ${id}`)
    return { ...definition, status: "done", ...verdict.checks[id] }
  })
  const flow = checks.find((check) => check.id === "security_deep_flow_analysis")
  if (flow) flow.details = { ...flow.details, runtimeProfiles: profiles }

  return {
    checks,
    screenshots: screenshotViewsFromPayload(findPayload(artifacts, "screenshot")),
    profiles,
    suspiciousSignals: verdict.signals,
    notes: verdict.notes,
    runtimeSecurityStatus: verdict.runtimeSecurityStatus,
  }
}
