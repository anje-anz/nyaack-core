import { hasBotWallSignal } from "./scan-narrative"
import type { DomainInfo, ScanCheckResult } from "./types"
import {
  extractHostnameFromInput,
  isPagePath,
  originUrlFromTarget,
  targetPathname,
} from "./validation"

export type OriginKind =
  | "managed_site"
  | "custom_origin"
  | "spa_or_app"
  | "api_like"
  | "occluded"
  | "not_web"
  | "refused"

export type PortraitOcclusion = "none" | "bot_wall" | "tls_mute" | "empty_http" | "no_http"

export type PortraitEvidence = {
  kind: string
  value: string
  confidence: "low" | "medium" | "high"
}

export type OriginPortrait = {
  kind: OriginKind
  reason: string
  subject: "origin" | "page"
  hostname: string
  targetUrl: string
  pathname: string
  platform: string
  architecture: string
  silhouette: string
  occlusion: PortraitOcclusion
  evidence: PortraitEvidence[]
  confidence: "low" | "medium" | "high"
}

const SPA_ARCHITECTURES = new Set([
  "nextjs",
  "nuxt",
  "sveltekit",
  "react-spa",
  "flutter-web",
  "framer-runtime",
  "webflow-runtime",
])

const STACK_HINTS: Array<{ pattern: RegExp; label: string }> = [
  { pattern: /express/i, label: "Express" },
  { pattern: /\bphp\b/i, label: "PHP" },
  { pattern: /django|csrftoken|werkzeug|gunicorn/i, label: "Python/Django" },
  { pattern: /jsessionid|tomcat|jetty|servlet/i, label: "Java" },
  { pattern: /next\.js|_next/i, label: "Next.js" },
]

function reasonOf(check: ScanCheckResult | undefined): string {
  return typeof check?.details?.reason === "string" ? check.details.reason : ""
}

function stringDetail(check: ScanCheckResult | undefined, key: string): string {
  const value = check?.details?.[key]
  return typeof value === "string" ? value : ""
}

export function displaySubject(portrait: OriginPortrait): string {
  if (portrait.subject === "page") return portrait.targetUrl.replace(/\/$/, "")
  return portrait.hostname
}

export function isSpaOrAppCoverage(portrait: OriginPortrait): boolean {
  if (portrait.kind === "spa_or_app") return true
  if (portrait.kind === "occluded" || portrait.kind === "not_web" || portrait.kind === "refused") return false
  return SPA_ARCHITECTURES.has(portrait.architecture)
}

export function hasSpaArchitectureHint(portrait: OriginPortrait): boolean {
  return portrait.kind === "spa_or_app" || SPA_ARCHITECTURES.has(portrait.architecture)
}

export function isOccludedCoverage(portrait: OriginPortrait): boolean {
  return portrait.kind === "occluded"
}

export function buildOriginPortrait(input: {
  hostname: string
  targetUrl?: string | null
  checks: ScanCheckResult[]
  domainInfo?: DomainInfo | null
}): OriginPortrait {
  const hostname =
    extractHostnameFromInput(input.hostname) || input.hostname.trim().toLowerCase() || "unknown"
  const targetUrl = input.targetUrl?.trim() || originUrlFromTarget(`https://${hostname}/`)
  const pathname = targetPathname(targetUrl)
  const subject: OriginPortrait["subject"] = isPagePath(targetUrl) ? "page" : "origin"
  const platformCheck = input.checks.find((check) => check.id === "hosting_platform")
  const statusCheck = input.checks.find((check) => check.id === "status_code")
  const sslCheck = input.checks.find((check) => check.id === "ssl_validity")
  const ipCheck = input.checks.find((check) => check.id === "hosting_ip")
  const contentCheck = input.checks.find((check) => check.id === "content_hash")

  const platform =
    input.domainInfo?.platform
    || stringDetail(platformCheck, "platform")
    || "Unknown"
  const architecture =
    input.domainInfo?.architecture
    || stringDetail(platformCheck, "architecture")
    || "static-or-unknown"
  const serverSignature =
    input.domainInfo?.serverSignature
    || [stringDetail(platformCheck, "serverHeader"), stringDetail(platformCheck, "poweredByHeader")]
      .filter((value) => value && value !== "N/A")
      .join(" | ")
  const contentType = (
    input.domainInfo?.contentType
    || stringDetail(platformCheck, "contentType")
  ).toLowerCase()
  const platformConfidence =
    input.domainInfo?.platformConfidence
    ?? (typeof platformCheck?.details?.platformConfidence === "number"
      ? platformCheck.details.platformConfidence
      : 0)
  const contentLength =
    typeof contentCheck?.details?.contentLength === "number"
      ? contentCheck.details.contentLength
      : 0

  const botWall = hasBotWallSignal(input.checks)
  const httpUnreachable = reasonOf(statusCheck) === "http_status_unreachable" || statusCheck?.status === "failed"
  const tlsMute = reasonOf(sslCheck).includes("ssl_missing") || (sslCheck?.status === "failed" && httpUnreachable)
  const emptyHttp = !httpUnreachable && contentLength === 0 && !botWall
  const ipOk = Boolean(input.domainInfo?.ip && input.domainInfo.ip !== "Unknown") || ipCheck?.status === "done"

  const evidence: PortraitEvidence[] = []
  if (platform && platform !== "Unknown") {
    evidence.push({ kind: "platform", value: platform, confidence: platformConfidence >= 0.75 ? "high" : "medium" })
  }
  if (architecture && architecture !== "static-or-unknown") {
    evidence.push({ kind: "architecture", value: architecture, confidence: "medium" })
  }
  if (serverSignature && serverSignature !== "N/A") {
    evidence.push({ kind: "server", value: serverSignature, confidence: "low" })
  }
  if (contentType && contentType !== "n/a") {
    evidence.push({ kind: "content-type", value: contentType, confidence: "medium" })
  }
  const hintHaystack = `${serverSignature} ${contentType} ${stringDetail(platformCheck, "generator")}`
  for (const hint of STACK_HINTS) {
    if (hint.pattern.test(hintHaystack)) {
      evidence.push({ kind: "stack-hint", value: hint.label, confidence: "low" })
    }
  }

  let kind: OriginKind = "custom_origin"
  let occlusion: PortraitOcclusion = "none"
  let confidence: OriginPortrait["confidence"] = "medium"

  if (botWall) {
    kind = "occluded"
    occlusion = "bot_wall"
    confidence = "high"
  } else if (httpUnreachable && ipOk) {
    kind = "not_web"
    occlusion = tlsMute ? "tls_mute" : "no_http"
    confidence = "medium"
  } else if (httpUnreachable && !ipOk) {
    kind = "not_web"
    occlusion = "no_http"
    confidence = "low"
  } else if (
    /json|xml|javascript/.test(contentType)
    && !contentType.includes("html")
    && contentLength < 8_000
  ) {
    kind = "api_like"
    confidence = "medium"
  } else if (platform !== "Unknown" && platformConfidence >= 0.45) {
    kind = "managed_site"
    confidence = platformConfidence >= 0.75 ? "high" : "medium"
  } else if (SPA_ARCHITECTURES.has(architecture) && (platform === "Unknown" || platformConfidence < 0.45)) {
    kind = "spa_or_app"
    confidence = "medium"
  } else if (emptyHttp) {
    kind = "custom_origin"
    occlusion = "empty_http"
    confidence = "low"
  } else {
    kind = "custom_origin"
    confidence = "medium"
  }

  const silhouette =
    platform !== "Unknown"
      ? platform
      : architecture !== "static-or-unknown"
        ? architecture
        : serverSignature && serverSignature !== "N/A"
          ? serverSignature
          : "undeclared"

  const reasonByKind: Record<OriginKind, string> = {
    managed_site: "portrait_managed_site",
    custom_origin: "portrait_custom_origin",
    spa_or_app: "portrait_spa_or_app",
    api_like: "portrait_api_like",
    occluded: "portrait_occluded",
    not_web: "portrait_not_web",
    refused: "portrait_refused",
  }

  return {
    kind,
    reason: reasonByKind[kind],
    subject,
    hostname,
    targetUrl,
    pathname,
    platform,
    architecture,
    silhouette,
    occlusion,
    evidence,
    confidence,
  }
}
