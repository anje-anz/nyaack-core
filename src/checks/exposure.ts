import { createCheckList } from "./progress"
import { normalizeDomain, originUrl, sha256 } from "./utils"
import { getCachedHomepage } from "../http-cache"
import { extractScriptSrcs, extractSourceMappingUrls } from "../js-secrets"
import { readLimitedText } from "../limited-text"
import { readFirstPartyScript } from "../once"
import { safeScanFetch } from "../security"
import type { ScanCheckResult, ScanRuntimeContext } from "../types"
import { extractApexDomain } from "../validation"

export const SENSITIVE_PATHS = [
  "/.git/HEAD",
  "/.git/config",
  "/.svn/entries",
  "/.env",
  "/.env.production",
  "/.env.local",
  "/wp-config.php.bak",
  "/.DS_Store",
  "/phpinfo.php",
  "/backup.sql",
  "/.aws/credentials",
  "/storage/logs/laravel.log",
  "/server-status",
] as const

const SAMPLE_LIMIT = 512

export function classifyExposedSample(path: string, status: number, contentType: string, sample: string): boolean {
  if (status < 200 || status >= 300) return false
  const type = contentType.toLowerCase()
  if (type.includes("text/html") && !path.includes("phpinfo") && !path.includes("server-status")) return false
  const text = sample.slice(0, SAMPLE_LIMIT)
  if (path.endsWith("/.git/HEAD")) return /^ref:\s+refs\//i.test(text) || /^[0-9a-f]{40}/i.test(text.trim())
  if (path.endsWith("/.git/config")) return /\[core\]|\[remote\s+"/i.test(text)
  if (path.includes(".svn/entries")) return /^(?:\d+|dir\s)/m.test(text)
  if (path.endsWith(".map") || path.includes(".js.map")) {
    return /"version"\s*:\s*3/.test(text) && /"mappings"\s*:/.test(text)
  }
  if (path.includes("server-status")) return /Apache Server Status|Scoreboard/i.test(text)
  if (path.includes(".env") || path.includes("credentials")) {
    return /^(?:export\s+)?[A-Z][A-Z0-9_]*=.+/m.test(text) || /\[default\]|aws_access_key_id/i.test(text)
  }
  if (path.includes("wp-config")) return /DB_NAME|DB_PASSWORD|table_prefix/i.test(text)
  if (path.includes("phpinfo")) return /phpinfo\(|PHP Version/i.test(text)
  if (path.endsWith(".sql") || path.endsWith(".log")) return text.length > 40 && !type.includes("text/html")
  if (path.includes(".DS_Store")) return text.includes("Bud1") || text.includes("DSDB") || status === 200
  return text.length > 0 && !type.includes("text/html")
}

async function probePath(baseUrl: string, path: string): Promise<{
  path: string
  status: number
  contentType: string
  exposed: boolean
  sampleHash: string | null
}> {
  const url = new URL(path, baseUrl).toString()
  const response = await safeScanFetch(url, {
    method: "GET",
    headers: { accept: "*/*" },
    sameOriginOnly: true,
  })
  const contentType = response.headers.get("content-type") ?? ""
  const sample = await readLimitedText(response, SAMPLE_LIMIT)
  const exposed = classifyExposedSample(path, response.status, contentType, sample)
  return {
    path,
    status: response.status,
    contentType,
    exposed,
    sampleHash: exposed ? sha256(sample) : null,
  }
}

function parseSecurityTxt(body: string): { present: boolean; hasContact: boolean; expires: string | null; expired: boolean } {
  const text = body.trim()
  if (!text || text.startsWith("<")) return { present: false, hasContact: false, expires: null, expired: false }
  const hasContact = /^contact:/im.test(text)
  const looksLike = hasContact || /^expires:/im.test(text) || /^canonical:/im.test(text)
  const expires = text.match(/^expires:\s*(.+)$/im)?.[1]?.trim() ?? null
  const expiresAt = expires ? Date.parse(expires) : Number.NaN
  const expired = Number.isFinite(expiresAt) && expiresAt < Date.now()
  return { present: looksLike, hasContact, expires, expired }
}

export function evaluateSecurityTxt(present: boolean, hasContact: boolean, expired = false): {
  issueCount: number
  severity: "ok" | "warning"
  reason: "security_txt_ok" | "security_txt_incomplete" | "security_txt_missing" | "security_txt_expired"
} {
  if (!present) return { issueCount: 0, severity: "ok", reason: "security_txt_missing" }
  if (!hasContact) return { issueCount: 1, severity: "warning", reason: "security_txt_incomplete" }
  if (expired) return { issueCount: 1, severity: "warning", reason: "security_txt_expired" }
  return { issueCount: 0, severity: "ok", reason: "security_txt_ok" }
}

export async function runExposureChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const results = createCheckList(ctx)
  const domain = normalizeDomain(ctx.domain)
  const baseUrl = originUrl(ctx)
  void base.security_sensitive_file_exposure

  {
    const item = { ...base.security_sensitive_file_exposure }
    const findings: Array<{ path: string; status: number; contentType: string; sampleHash: string | null }> = []
    try {
      for (const path of SENSITIVE_PATHS) {
        try {
          ctx.onCheckProgress?.("security_sensitive_file_exposure", path)
          const probed = await probePath(baseUrl, path)
          if (probed.exposed) {
            findings.push({
              path: probed.path,
              status: probed.status,
              contentType: probed.contentType,
              sampleHash: probed.sampleHash,
            })
          }
        } catch {
          // Keep scanning remaining paths.
        }
      }
      const homepage = getCachedHomepage(ctx)
      const html = homepage.botWall?.detected && !homepage.botWall.resolved ? "" : homepage.html
      const mapCandidates = extractSourceMappingUrls(html)
      const pageHost = new URL(baseUrl).hostname
      const apex = extractApexDomain(domain)
      const scriptSrcs = extractScriptSrcs(html).slice(0, 3)
      for (const src of scriptSrcs) {
        try {
          const scriptUrl = new URL(src, baseUrl)
          const host = scriptUrl.hostname.toLowerCase()
          if (host !== pageHost && host !== apex && !host.endsWith(`.${apex}`)) continue
          const body = await readFirstPartyScript(ctx, scriptUrl.toString())
          if (body === null) continue
          mapCandidates.push(...extractSourceMappingUrls(body))
        } catch {
          // skip unreachable first-party scripts
        }
      }
      for (const candidate of [...new Set(mapCandidates)].slice(0, 3)) {
        try {
          const mapUrl = new URL(candidate, baseUrl)
          const mapHost = mapUrl.hostname.toLowerCase()
          if (mapHost && mapHost !== pageHost && mapHost !== apex && !mapHost.endsWith(`.${apex}`)) continue
          const probed = await probePath(baseUrl, mapUrl.pathname + mapUrl.search)
          if (probed.exposed) {
            findings.push({
              path: probed.path,
              status: probed.status,
              contentType: probed.contentType,
              sampleHash: probed.sampleHash,
            })
          }
        } catch {
          // skip invalid sourcemap URL
        }
      }
      const critical = findings.some((entry) =>
        entry.path.includes(".git") || entry.path.includes(".env") || entry.path.includes("credentials") || entry.path.includes("wp-config")
      )
      item.status = "done"
      item.issueCount = findings.length
      item.severity = findings.length === 0 ? "ok" : critical ? "critical" : "warning"
      item.summary =
        findings.length === 0
          ? "No sensitive file exposed on the known paths"
          : `Sensitive files exposed: ${findings.map((entry) => entry.path).join(", ")}`
      item.details = {
        reason: findings.length === 0 ? "sensitive_files_clear" : "sensitive_files_exposed",
        signalType: findings.length === 0 ? "informational" : "confirmed_risk",
        confidence: findings.length === 0 ? "medium" : "high",
        probedCount: SENSITIVE_PATHS.length,
        exposedPaths: findings.map((entry) => entry.path),
        findings,
      }
    } catch (error) {
      item.status = "failed"
      item.issueCount = 1
      item.severity = "warning"
      item.summary = "Sensitive file probe unavailable"
      item.details = {
        reason: "sensitive_files_probe_failed",
        signalType: "technical_failure",
        error: error instanceof Error ? error.message : "Unknown error",
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.security_security_txt }
    try {
      const candidates = ["/.well-known/security.txt", "/security.txt"]
      let present = false
      let hasContact = false
      let expired = false
      let expires: string | null = null
      let foundPath: string | null = null
      for (const path of candidates) {
        try {
          const response = await safeScanFetch(new URL(path, baseUrl).toString(), {
            method: "GET",
            sameOriginOnly: true,
          })
          if (response.status < 200 || response.status >= 300) continue
          const body = await readLimitedText(response, SAMPLE_LIMIT)
          const parsed = parseSecurityTxt(body)
          if (parsed.present) {
            present = true
            hasContact = parsed.hasContact
            expired = parsed.expired
            expires = parsed.expires
            foundPath = path
            break
          }
        } catch {
          // try next path
        }
      }
      const evaluated = evaluateSecurityTxt(present, hasContact, expired)
      item.status = "done"
      item.issueCount = evaluated.issueCount
      item.severity = evaluated.severity
      item.summary = present
        ? expired
          ? "security.txt expired"
          : hasContact
            ? "security.txt present"
            : "security.txt present without Contact"
        : "security.txt absent"
      item.details = {
        reason: evaluated.reason,
        signalType: evaluated.reason === "security_txt_incomplete" ? "suspicious_signal" : "informational",
        path: foundPath,
        hasContact,
        expires,
      }
    } catch (error) {
      item.status = "failed"
      item.issueCount = 1
      item.severity = "warning"
      item.summary = "security.txt not read"
      item.details = {
        reason: "security_txt_probe_failed",
        signalType: "technical_failure",
        error: error instanceof Error ? error.message : "Unknown error",
      }
    }
    results.push(item)
  }

  return results
}
