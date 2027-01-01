import type { LookupAddress, LookupOptions } from "node:dns"
import { lookup } from "node:dns/promises"
import { isIP } from "node:net"

import { Agent, fetch as undiciFetch } from "undici"

import { compilerUserAgent } from "./compiler-ua"
import { scanSignal, timeLimit, untilStopped } from "./scan-scope"
import { extractHostnameFromInput, isLikelyValidScanInput, normalizeTargetUrl } from "./validation"

const MAX_SAFE_FETCH_HOPS = 8

export type ScanTargetCode = "target_invalid" | "target_not_allowed"

const TARGET_MESSAGES: Record<ScanTargetCode, string> = {
  target_invalid: "Enter a valid domain or URL, for example example.com",
  target_not_allowed: "This address is private or not on the web",
}

/** Rejection of a scan target. The code is stable, so an interface can say it in its own language. */
export class ScanTargetError extends Error {
  override name = "ScanTargetError"

  constructor(readonly code: ScanTargetCode) {
    super(TARGET_MESSAGES[code])
  }
}

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split(".").map(Number)
  if (parts.length !== 4 || parts.some((value) => Number.isNaN(value) || value < 0 || value > 255)) return false
  const [a, b] = parts
  if (a === 0 || a === 10 || a === 127) return true
  if (a === 169 && b === 254) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 168) return true
  if (a === 100 && b >= 64 && b <= 127) return true
  if (a === 198 && (b === 18 || b === 19)) return true
  if (a === 192 && b === 0 && parts[2] === 2) return true
  if (a === 198 && b === 51 && parts[2] === 100) return true
  if (a === 203 && b === 0 && parts[2] === 113) return true
  if (a >= 224) return true
  return false
}

function stripIpv4Mapped(ip: string): string | null {
  const lower = ip.toLowerCase()
  if (lower.startsWith("::ffff:")) {
    const mapped = lower.slice("::ffff:".length)
    return isIP(mapped) === 4 ? mapped : null
  }
  return null
}

function isPrivateIpv6(ip: string): boolean {
  const mapped = stripIpv4Mapped(ip)
  if (mapped) return isPrivateIpv4(mapped)
  const lower = ip.toLowerCase()
  return (
    lower === "::1" ||
    lower === "::" ||
    lower.startsWith("fc") ||
    lower.startsWith("fd") ||
    lower.startsWith("fe80:") ||
    lower.startsWith("ff")
  )
}

export function isPrivateIp(ip: string): boolean {
  const version = isIP(ip)
  if (version === 4) return isPrivateIpv4(ip)
  if (version === 6) return isPrivateIpv6(ip)
  return false
}

export function isBlockedHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, "")
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    return true
  }
  if (host === "metadata.google.internal" || host === "metadata.google.internal.") return true
  if (host === "169.254.169.254") return true

  const ipVersion = isIP(host)
  if (ipVersion === 4) return isPrivateIpv4(host)
  if (ipVersion === 6) return isPrivateIpv6(host)

  return false
}

const ADDRESS_TTL_MS = 30_000
const ADDRESS_CAP = 500
const addresses = new Map<string, { value: Promise<LookupAddress[]>; expiresAt: number }>()

/** One short-lived answer per host, so the address that was checked is the address that gets the connection. */
function resolveAddresses(hostname: string): Promise<LookupAddress[]> {
  const key = hostname.toLowerCase().replace(/\.$/, "")
  const known = addresses.get(key)
  if (known && known.expiresAt > Date.now()) return known.value
  const value = lookup(key, { all: true })
  addresses.delete(key)
  addresses.set(key, { value, expiresAt: Date.now() + ADDRESS_TTL_MS })
  value.catch(() => {
    if (addresses.get(key)?.value === value) addresses.delete(key)
  })
  if (addresses.size > ADDRESS_CAP) addresses.delete(addresses.keys().next().value as string)
  return value
}

export async function resolvesToPrivateIp(hostname: string): Promise<boolean> {
  if (isIP(hostname)) return isPrivateIp(hostname)
  // A stop must throw here: an unanswered question would pass for a public address.
  const found = await untilStopped(resolveAddresses(hostname).catch(() => []))
  return found.some((entry) => isPrivateIp(entry.address))
}

type LookupCallback = (
  error: NodeJS.ErrnoException | null,
  address: string | LookupAddress[],
  family?: number
) => void

/** Socket lookup for scan connections. A private address fails here, at connect time, not only before it. */
export function guardedLookup(hostname: string, options: LookupOptions, callback: LookupCallback): void {
  resolveAddresses(hostname).then(
    (found) => {
      if (found.some((entry) => isPrivateIp(entry.address))) {
        callback(new ScanTargetError("target_not_allowed"), "")
        return
      }
      const family = options.family === 4 || options.family === "IPv4" ? 4 : options.family === 6 || options.family === "IPv6" ? 6 : 0
      const usable = family ? found.filter((entry) => entry.family === family) : found
      if (usable.length === 0) {
        callback(Object.assign(new Error(`ENOTFOUND ${hostname}`), { code: "ENOTFOUND" }), "")
        return
      }
      if (options.all) callback(null, usable)
      else callback(null, usable[0].address, usable[0].family)
    },
    (error: NodeJS.ErrnoException) => callback(error, "")
  )
}

let scanAgent: Agent | null = null

function scanDispatcher(): Agent {
  scanAgent ??= new Agent({ connect: { lookup: guardedLookup as never } })
  return scanAgent
}

export async function assertSafeScanUrl(rawUrl: string): Promise<URL> {
  let parsed: URL
  try {
    parsed = new URL(rawUrl)
  } catch {
    throw new ScanTargetError("target_not_allowed")
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new ScanTargetError("target_not_allowed")
  }
  const hostname = parsed.hostname.replace(/^\[|\]$/g, "")
  if (isBlockedHostname(hostname) || (await resolvesToPrivateIp(hostname))) {
    throw new ScanTargetError("target_not_allowed")
  }
  return parsed
}

export const DEFAULT_SCAN_FETCH_TIMEOUT_MS = 12_000

export type RedirectStep = {
  url: string
  status: number
  location?: string
}

export type SafeScanFetchInit = RequestInit & {
  sameOriginOnly?: boolean
  timeoutMs?: number
  /** Called once per answer, redirects included, in order. */
  onHop?: (step: RedirectStep) => void
}

function withScanHeaders(headers?: HeadersInit): Headers {
  const merged = new Headers({
    accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "accept-language": "en-US,en;q=0.9",
    "user-agent": compilerUserAgent(),
  })
  if (!headers) return merged
  new Headers(headers).forEach((value, key) => {
    merged.set(key, value)
  })
  return merged
}

export async function safeScanFetch(input: string, init?: SafeScanFetchInit): Promise<Response> {
  const { sameOriginOnly, headers, timeoutMs, signal, onHop, ...fetchInit } = init ?? {}
  const hopTimeoutMs = timeoutMs ?? DEFAULT_SCAN_FETCH_TIMEOUT_MS
  let current = input
  let response: Response | null = null

  for (let hop = 0; hop < MAX_SAFE_FETCH_HOPS; hop++) {
    scanSignal()?.throwIfAborted()
    const parsed = await assertSafeScanUrl(current)
    response = (await undiciFetch(parsed, {
      ...(fetchInit as object),
      headers: Object.fromEntries(withScanHeaders(headers)),
      signal: timeLimit(hopTimeoutMs, signal),
      redirect: "manual",
      dispatcher: scanDispatcher(),
    })) as unknown as Response
    onHop?.({
      url: parsed.toString(),
      status: response.status,
      location: response.headers.get("location") ?? undefined,
    })
    if (![301, 302, 303, 307, 308].includes(response.status)) {
      return response
    }
    const location = response.headers.get("location")
    if (!location) return response
    const next = new URL(location, parsed)
    if (sameOriginOnly) {
      const fromHost = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase()
      const toHost = next.hostname.replace(/^\[|\]$/g, "").toLowerCase()
      if (fromHost !== toHost) return response
    }
    await response.body?.cancel().catch(() => undefined)
    current = next.toString()
  }

  throw new Error("Too many redirects")
}

export async function validateAndNormalizeScanTarget(raw: string): Promise<{
  inputUrl: string
  hostname: string
}> {
  if (!isLikelyValidScanInput(raw)) {
    throw new ScanTargetError("target_invalid")
  }

  const targetUrl = normalizeTargetUrl(raw)
  const hostname = extractHostnameFromInput(raw)
  if (!targetUrl || !hostname) {
    throw new ScanTargetError("target_invalid")
  }
  await assertSafeScanUrl(targetUrl)

  return {
    inputUrl: targetUrl,
    hostname,
  }
}
