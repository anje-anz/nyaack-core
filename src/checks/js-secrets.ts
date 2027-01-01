import { createCheckList } from "./progress"
import { normalizeDomain, pageUrl } from "./utils"
import { applyBotWallSkip } from "../bot-wall"
import { getCachedHomepage } from "../http-cache"
import { extractScriptSrcs, scanJsForSecrets, type JsSecretHit } from "../js-secrets"
import { readFirstPartyScript } from "../once"
import type { ScanCheckResult, ScanRuntimeContext } from "../types"
import { extractApexDomain } from "../validation"

const SCRIPT_CAP = 8

function isSameSite(baseHost: string, candidate: string): boolean {
  const base = extractApexDomain(baseHost)
  const host = candidate.toLowerCase().replace(/\.$/, "")
  return host === baseHost || host === base || host.endsWith(`.${base}`)
}

function resolveScriptUrl(src: string, baseUrl: string): string | null {
  try {
    return new URL(src, baseUrl).toString()
  } catch {
    return null
  }
}

export async function runJsSecretChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const results = createCheckList(ctx)
  const item = { ...base.security_js_secrets }
  const domain = normalizeDomain(ctx.domain)
  const baseUrl = pageUrl(ctx)
  const homepage = getCachedHomepage(ctx)
  const html = homepage.html
  const botWall = homepage.botWall

  if (ctx.includeCt === false) {
    item.status = "done"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = "JavaScript secrets are not part of a guest scan"
    item.details = { reason: "js_secrets_skipped_tier", signalType: "informational" }
    results.push(item)
    return results
  }

  if (!html) {
    if (botWall?.detected && !botWall.resolved) {
      applyBotWallSkip(item, botWall, "html")
      results.push(item)
      return results
    }
    item.status = "done"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = "No HTML to find the scripts in"
    item.details = { reason: "js_secrets_no_html", signalType: "informational" }
    results.push(item)
    return results
  }

  try {
    const srcs = extractScriptSrcs(html)
    const sameOrigin: string[] = []
    for (const src of srcs) {
      const absolute = resolveScriptUrl(src, baseUrl)
      if (!absolute) continue
      const host = new URL(absolute).hostname
      if (!isSameSite(domain, host)) continue
      if (!sameOrigin.includes(absolute)) sameOrigin.push(absolute)
      if (sameOrigin.length >= SCRIPT_CAP) break
    }
    const findings: JsSecretHit[] = []
    for (const scriptUrl of sameOrigin) {
      try {
        const body = await readFirstPartyScript(ctx, scriptUrl)
        if (body === null) continue
        const path = new URL(scriptUrl).pathname
        findings.push(...scanJsForSecrets(body, path))
      } catch {
        // keep remaining scripts
      }
    }
    const unique = findings.filter((hit, index, list) =>
      list.findIndex((entry) => entry.kind === hit.kind && entry.scriptPath === hit.scriptPath && entry.matchHash === hit.matchHash) === index
    )
    item.status = "done"
    item.issueCount = unique.length
    item.severity = unique.length === 0 ? "ok" : unique.some((hit) => hit.kind === "private_key" || hit.kind === "stripe_sk" || hit.kind === "aws_aki") ? "critical" : "warning"
    item.summary =
      unique.length === 0
        ? "No known secret in the sampled first-party JavaScript"
        : `Possible secrets in JavaScript: ${unique.map((hit) => hit.kind).join(", ")}`
    item.details = {
      reason: unique.length === 0 ? "js_secrets_clear" : "js_secrets_hit",
      signalType: unique.length === 0 ? "informational" : "confirmed_risk",
      confidence: unique.length === 0 ? "medium" : "high",
      scannedScripts: sameOrigin.length,
      findings: unique,
    }
  } catch (error) {
    item.status = "failed"
    item.issueCount = 1
    item.severity = "warning"
    item.summary = "JavaScript secrets not read"
    item.details = {
      reason: "js_secrets_failed",
      signalType: "technical_failure",
      error: error instanceof Error ? error.message : "Unknown error",
    }
  }
  results.push(item)
  return results
}
