import { applyBotWallSkip } from "../bot-wall"
import { createCheckList } from "./progress"
import { pageUrl } from "./utils"
import { ensureCachedHomepage, hostOfUrl, withSubjectHost } from "../http-cache"
import type { IssueSeverity, ScanCheckResult, ScanRuntimeContext } from "../types"

const HSTS_USEFUL_SECONDS = 86_400

export type QualityAssessment = {
  reason: string
  severity: IssueSeverity
  issueCount: number
  signalType: "informational" | "technical_failure"
  summary: string
  extra?: Record<string, unknown>
}

function ok(reason: string, summary: string, extra?: Record<string, unknown>): QualityAssessment {
  return { reason, severity: "ok", issueCount: 0, signalType: "informational", summary, extra }
}

function warn(reason: string, summary: string, extra?: Record<string, unknown>): QualityAssessment {
  return { reason, severity: "warning", issueCount: 1, signalType: "informational", summary, extra }
}

export function assessHsts(header: string | null): QualityAssessment {
  if (!header?.trim()) return ok("hsts_not_present", "No HSTS on this document.")
  const match = header.match(/max-age\s*=\s*(\d+)/i)
  const maxAge = match ? Number(match[1]) : null
  const preload = /\bpreload\b/i.test(header)
  if (maxAge === null || maxAge < HSTS_USEFUL_SECONDS) {
    return warn("hsts_ineffective", header.trim().slice(0, 180), { maxAge, preload })
  }
  return ok("hsts_max_age_ok", `max-age=${maxAge}`, { maxAge, preload })
}

function cspDirectives(header: string): Record<string, string[]> {
  const out: Record<string, string[]> = {}
  for (const part of header.split(";")) {
    const tokens = part.trim().split(/\s+/).filter(Boolean)
    if (tokens.length === 0) continue
    out[tokens[0].toLowerCase()] = tokens.slice(1).map((token) => token.toLowerCase())
  }
  return out
}

export function assessCsp(header: string | null): QualityAssessment {
  if (!header?.trim()) return ok("csp_not_present", "No CSP on this document.")
  const directives = cspDirectives(header)
  const hasScriptPolicy = Boolean(directives["script-src"] || directives["default-src"])
  const script = directives["script-src"] ?? directives["default-src"] ?? []
  if (!hasScriptPolicy) return warn("csp_script_src_missing", "no script-src")
  if (script.includes("'unsafe-eval'")) return warn("csp_unsafe_eval", "script-src")
  if (script.includes("'unsafe-inline'")) return warn("csp_unsafe_inline", "script-src")
  return ok("csp_script_src_ok", "script-src")
}

export function assessCors(header: string | null): QualityAssessment {
  if (!header?.trim()) return ok("cors_not_present", "No CORS on this document.")
  const values = header.split(",").map((value) => value.trim())
  if (values.includes("*")) return warn("cors_wildcard", "*")
  return ok("cors_origin_scoped", values.slice(0, 3).join(", "))
}

function attr(attrs: string, name: string): string | null {
  const match = attrs.match(new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>]+))`, "i"))
  if (!match) return null
  return match[1] ?? match[2] ?? match[3] ?? ""
}

function scriptHost(src: string, documentHost: string): string | null {
  try {
    const url = src.startsWith("//") ? new URL(`https:${src}`) : new URL(src, `https://${documentHost}/`)
    if (url.protocol !== "https:" && url.protocol !== "http:") return null
    return url.hostname.toLowerCase()
  } catch {
    return null
  }
}

function sameSite(baseHost: string, candidate: string): boolean {
  return candidate === baseHost || candidate.endsWith(`.${baseHost}`)
}

export function assessNamedHeader(header: string | null, presentReason: string, absentReason: string, label: string): QualityAssessment {
  if (header?.trim()) return ok(presentReason, header.trim().slice(0, 180))
  return ok(absentReason, `${label} absent`)
}

export function assessMixedContent(html: string): QualityAssessment {
  const hits = [...html.matchAll(/<(?:script|img|iframe|source|video|audio|embed)\b[^>]*(?:src|srcset)=["'][^"']*http:\/\/[^"']+/gi)]
    .map((match) => match[0].slice(0, 140))
  if (hits.length === 0) return ok("mixed_content_absent", "No http src on scripts, images or iframes.")
  return warn("mixed_content_present", String(hits.length), { samples: hits.slice(0, 5) })
}

export function assessSri(html: string, documentHost: string): QualityAssessment {
  const missing: string[] = []
  let thirdParty = 0
  const tags = html.match(/<script\b[^>]*>/gi) ?? []
  for (const tag of tags) {
    const src = attr(tag, "src")
    if (!src) continue
    const host = scriptHost(src, documentHost)
    if (!host || sameSite(documentHost, host)) continue
    thirdParty += 1
    if (!attr(tag, "integrity")) missing.push(host)
  }
  if (thirdParty === 0) return ok("sri_no_third_party", "No third-party script on this document.")
  if (missing.length === 0) return ok("sri_integrity_present", `${thirdParty}`)
  const unique = [...new Set(missing)]
  return warn("sri_missing_integrity", unique.slice(0, 3).join(", "), { count: unique.length })
}

export function parseMtaStsMode(policy: string): "enforce" | "testing" | "none" | null {
  const match = policy.match(/^\s*mode\s*:\s*(enforce|testing|none)\s*$/im)
  const mode = match?.[1]?.toLowerCase()
  if (mode === "enforce" || mode === "testing" || mode === "none") return mode
  return null
}

export function assessMtaSts(input: {
  declared: boolean
  mode: "enforce" | "testing" | "none" | null
  unavailable: boolean
}): QualityAssessment {
  if (!input.declared) return ok("mta_sts_not_declared", "No MTA-STS record.")
  if (input.unavailable) {
    return {
      reason: "mta_sts_policy_unavailable",
      severity: "warning",
      issueCount: 1,
      signalType: "technical_failure",
      summary: "MTA-STS policy not read.",
    }
  }
  if (input.mode === "enforce") return ok("mta_sts_mode_enforce", "enforce")
  return warn("mta_sts_mode_weak", input.mode ?? "no mode")
}

function applyAssessment(item: ScanCheckResult, assessment: QualityAssessment): ScanCheckResult {
  item.status = "done"
  item.issueCount = assessment.issueCount
  item.severity = assessment.severity
  item.summary = assessment.summary
  item.details = {
    reason: assessment.reason,
    signalType: assessment.signalType,
    ...assessment.extra,
  }
  return item
}

export async function runDocumentQualityChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const results = createCheckList(ctx)
  const baseUrl = pageUrl(ctx)
  const requestedHost = new URL(baseUrl).hostname.toLowerCase()
  void base.security_hsts_quality
  const document = await ensureCachedHomepage(ctx, baseUrl, "security_hsts_quality").catch(() => null)
  const headers = document?.headers ?? null
  const html = document?.html ?? ""
  const wall = document?.botWall ?? null
  const blocked = Boolean(wall?.detected && !wall.resolved)
  const documentHost = hostOfUrl(document?.finalUrl) ?? requestedHost

  const headerChecks: Array<[string, QualityAssessment]> = blocked || !headers
    ? []
    : [
        ["security_hsts_quality", assessHsts(headers.get("strict-transport-security"))],
        ["security_csp_quality", assessCsp(headers.get("content-security-policy"))],
        ["security_cors_quality", assessCors(headers.get("access-control-allow-origin"))],
        [
          "security_permissions_policy",
          assessNamedHeader(headers.get("permissions-policy"), "permissions_policy_present", "permissions_policy_absent", "Permissions-Policy"),
        ],
        [
          "security_coop",
          assessNamedHeader(headers.get("cross-origin-opener-policy"), "coop_present", "coop_absent", "Cross-Origin-Opener-Policy"),
        ],
        [
          "security_corp",
          assessNamedHeader(headers.get("cross-origin-resource-policy"), "corp_present", "corp_absent", "Cross-Origin-Resource-Policy"),
        ],
      ]

  for (const id of [
    "security_hsts_quality",
    "security_csp_quality",
    "security_cors_quality",
    "security_permissions_policy",
    "security_coop",
    "security_corp",
  ] as const) {
    const item = { ...base[id] }
    if (blocked && wall) {
      applyBotWallSkip(item, wall, "headers")
    } else if (!headers) {
      item.status = "failed"
      item.issueCount = 1
      item.severity = "warning"
      item.summary = "Headers unavailable"
      item.details = { reason: "fetch_failed", signalType: "technical_failure" }
    } else {
      const assessment = headerChecks.find((entry) => entry[0] === id)?.[1]
      if (assessment) applyAssessment(item, assessment)
    }
    results.push(withSubjectHost(item, requestedHost, documentHost))
  }

  const sri = { ...base.security_sri }
  if (blocked && wall) {
    applyBotWallSkip(sri, wall, "html")
  } else if (!html) {
    sri.status = "failed"
    sri.issueCount = 1
    sri.severity = "warning"
    sri.summary = "HTML unavailable"
    sri.details = { reason: "missing_html", signalType: "technical_failure" }
  } else {
    applyAssessment(sri, assessSri(html, documentHost))
  }
  results.push(withSubjectHost(sri, requestedHost, documentHost))

  const mixed = { ...base.security_mixed_content }
  if (blocked && wall) {
    applyBotWallSkip(mixed, wall, "html")
  } else if (!html) {
    mixed.status = "failed"
    mixed.issueCount = 1
    mixed.severity = "warning"
    mixed.summary = "HTML unavailable"
    mixed.details = { reason: "missing_html", signalType: "technical_failure" }
  } else {
    applyAssessment(mixed, assessMixedContent(html))
  }
  results.push(withSubjectHost(mixed, requestedHost, documentHost))
  return results
}
