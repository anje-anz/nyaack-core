function isValidIpv4(host: string): boolean {
  const parts = host.split(".")
  if (parts.length !== 4) return false
  return parts.every((part) => {
    if (!/^\d+$/.test(part)) return false
    const value = Number(part)
    return value >= 0 && value <= 255
  })
}

function isIpLiteral(host: string): boolean {
  return isValidIpv4(host) || host.includes(":")
}

function isValidHostname(host: string): boolean {
  if (host.length < 1 || host.length > 253) return false
  if (!host.includes(".")) return false
  const labels = host.split(".")
  return labels.every((label) => {
    if (!label || label.length > 63) return false
    if (!/^[a-z0-9-]+$/i.test(label)) return false
    if (label.startsWith("-") || label.endsWith("-")) return false
    return true
  })
}

export function normalizeScanInput(raw: string): string {
  const trimmed = raw.trim()
  if (!trimmed) return ""
  if (/^https?:\/\//i.test(trimmed)) return trimmed
  return `https://${trimmed}`
}

/** Canonical scan URL: http(s), no hash, no query, pathname default `/`. */
export function normalizeTargetUrl(raw: string): string | null {
  try {
    const parsed = new URL(normalizeScanInput(raw))
    if (!["http:", "https:"].includes(parsed.protocol)) return null
    parsed.hash = ""
    parsed.search = ""
    parsed.hostname = parsed.hostname.toLowerCase()
    if (!parsed.pathname) parsed.pathname = "/"
    return parsed.toString()
  } catch {
    return null
  }
}

export function targetPathname(targetUrl: string): string {
  try {
    const path = new URL(targetUrl).pathname
    return path || "/"
  } catch {
    return "/"
  }
}

export function isPagePath(targetUrl: string): boolean {
  const path = targetPathname(targetUrl)
  return path !== "/" && path !== ""
}

export function originUrlFromTarget(targetUrl: string): string {
  try {
    const parsed = new URL(targetUrl)
    return `${parsed.protocol}//${parsed.host}/`
  } catch {
    return targetUrl
  }
}

export function extractHostnameFromInput(raw: string): string | null {
  try {
    const normalized = normalizeTargetUrl(raw) ?? normalizeScanInput(raw)
    if (!normalized) return null
    const parsed = new URL(normalized)
    if (!["http:", "https:"].includes(parsed.protocol)) return null
    return parsed.hostname.toLowerCase()
  } catch {
    return null
  }
}

export function isLikelyValidScanInput(raw: string): boolean {
  const host = extractHostnameFromInput(raw)
  if (!host) return false
  return isValidIpv4(host) || isValidHostname(host)
}

const COMMON_SECOND_LEVEL_SUFFIXES = new Set([
  "co.uk",
  "org.uk",
  "gov.uk",
  "ac.uk",
  "com.au",
  "net.au",
  "org.au",
  "co.jp",
  "com.br",
  "com.mx",
])

export function extractApexDomain(hostname: string): string {
  const host = hostname.toLowerCase().replace(/^\*\./, "").replace(/\.$/, "")
  if (isIpLiteral(host)) return host

  const labels = host.split(".")
  if (labels.length <= 2) return host

  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`
  if (COMMON_SECOND_LEVEL_SUFFIXES.has(lastTwo) && labels.length >= 3) {
    return `${labels[labels.length - 3]}.${lastTwo}`
  }

  return lastTwo
}

export type RegistrableRelation = "same_registrable" | "other_registrable"

export function registrableRelation(compiledHost: string, otherHost: string): RegistrableRelation {
  return extractApexDomain(compiledHost) === extractApexDomain(otherHost)
    ? "same_registrable"
    : "other_registrable"
}

export function isSubdomain(hostname: string): boolean {
  const apex = extractApexDomain(hostname)
  return hostname.toLowerCase() !== apex
}
