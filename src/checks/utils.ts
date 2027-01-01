import { createHash } from "node:crypto"
import { resolve4 } from "../dns"

import { extractHostnameFromInput, normalizeScanInput, originUrlFromTarget } from "../validation"
import type { ScanRuntimeContext } from "../types"

export function normalizeDomain(raw: string): string {
  const hostname = extractHostnameFromInput(raw)
  return hostname ?? raw.trim().toLowerCase()
}

export function toUrl(domain: string): string {
  return normalizeScanInput(domain)
}

export function pageUrl(ctx: Pick<ScanRuntimeContext, "targetUrl" | "domain">): string {
  return ctx.targetUrl || toUrl(ctx.domain)
}

export function originUrl(ctx: Pick<ScanRuntimeContext, "targetUrl" | "hostname" | "domain">): string {
  if (ctx.targetUrl) return originUrlFromTarget(ctx.targetUrl)
  return toUrl(ctx.hostname || ctx.domain)
}

export async function getPrimaryIp(domain: string): Promise<string | null> {
  try {
    const ips = await resolve4(normalizeDomain(domain))
    return ips[0] ?? null
  } catch {
    return null
  }
}

export function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex")
}

export function getHostname(input: string): string {
  const hostname = extractHostnameFromInput(input)
  if (!hostname) throw new Error("Invalid hostname")
  return hostname
}

export function severityFromIssueCount(issueCount: number): "ok" | "warning" | "critical" {
  if (issueCount <= 0) return "ok"
  if (issueCount === 1) return "warning"
  return "critical"
}
