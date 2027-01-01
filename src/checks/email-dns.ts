import { resolveMx, resolveCaa, resolveTxt } from "../dns"

import { fillDnssecChainCheck } from "./dnssec-chain"
import { assessMtaSts, parseMtaStsMode } from "./document-quality"
import { createCheckList } from "./progress"
import { normalizeDomain } from "./utils"
import { readLimitedText } from "../limited-text"
import { compilerUserAgent } from "../compiler-ua"
import { timeLimit } from "../scan-scope"
import { safeScanFetch } from "../security"
import type { ScanCheckResult, ScanRuntimeContext } from "../types"
import { extractApexDomain } from "../validation"
import { once } from "../once"

const DKIM_SELECTORS = ["google", "selector1", "selector2", "k1", "s1", "default"]

async function readDkim(apex: string): Promise<{ present: true; selector: string } | { reason: "dkim_unread" }> {
  for (const selector of DKIM_SELECTORS) {
    const txt = flattenTxt(await resolveTxt(`${selector}._domainkey.${apex}`).catch(() => []))
    if (txt.some((entry) => /v=DKIM1/i.test(entry))) return { present: true, selector }
  }
  return { reason: "dkim_unread" }
}

function flattenTxt(records: string[][]): string[] {
  return records.map((parts) => parts.join("").trim()).filter(Boolean)
}

export function parseSpfRecords(txtRecords: string[]): { present: boolean; record: string | null } {
  const record = txtRecords.find((entry) => /^v=spf1(?:\s|$)/i.test(entry)) ?? null
  return { present: Boolean(record), record }
}

export function countSpfLookups(record: string): { lookups: number; plusAll: boolean } {
  const tokens = record.trim().split(/\s+/).slice(1)
  let lookups = 0
  let plusAll = false
  for (const token of tokens) {
    const lower = token.toLowerCase()
    if (lower === "all" || lower === "+all") plusAll = true
    if (/^redirect=/i.test(token) || /^(?:include|a|mx|ptr|exists):/i.test(token) || /^(?:a|mx|ptr)$/i.test(token)) {
      lookups += 1
    }
  }
  return { lookups, plusAll }
}

const SPF_LOOKUP_LIMIT = 10

export type SpfExpansion = {
  lookups: number
  plusAll: boolean
  overLimit: boolean
  unread: boolean
  record: string | null
}

function spfMechanisms(record: string): { lookups: number; plusAll: boolean; includes: string[]; redirect: string | null } {
  const tokens = record.trim().split(/\s+/).slice(1)
  let lookups = 0
  let plusAll = false
  const includes: string[] = []
  let redirect: string | null = null
  for (const token of tokens) {
    const lower = token.toLowerCase()
    if (lower === "all" || lower === "+all") plusAll = true
    if (/^(?:a|mx|ptr)$/i.test(token) || /^(?:a|mx|ptr|exists):/i.test(token)) lookups += 1
    const include = token.match(/^include:(\S+)/i)
    if (include?.[1]) {
      lookups += 1
      includes.push(include[1].replace(/\.$/, "").toLowerCase())
    }
    const redir = token.match(/^redirect=(\S+)/i)
    if (redir?.[1]) {
      lookups += 1
      redirect = redir[1].replace(/\.$/, "").toLowerCase()
    }
  }
  return { lookups, plusAll, includes, redirect }
}

export async function expandSpfLookups(
  domain: string,
  lookupTxt: (name: string) => Promise<string[]>,
  seen = new Set<string>(),
  budget = { lookups: 0, plusAll: false, unread: false, overLimit: false, record: null as string | null }
): Promise<SpfExpansion> {
  const name = domain.replace(/\.$/, "").toLowerCase()
  if (seen.has(name) || budget.overLimit) {
    return { lookups: budget.lookups, plusAll: budget.plusAll, overLimit: budget.overLimit, unread: budget.unread, record: budget.record }
  }
  seen.add(name)
  let txt: string[]
  try {
    txt = await lookupTxt(name)
  } catch {
    budget.unread = true
    return { lookups: budget.lookups, plusAll: budget.plusAll, overLimit: budget.overLimit, unread: true, record: budget.record }
  }
  const parsed = parseSpfRecords(txt)
  if (!parsed.record) {
    if (budget.record) budget.unread = true
    return { lookups: budget.lookups, plusAll: budget.plusAll, overLimit: budget.overLimit, unread: budget.unread, record: budget.record }
  }
  if (!budget.record) budget.record = parsed.record
  const mechanisms = spfMechanisms(parsed.record)
  budget.plusAll = budget.plusAll || mechanisms.plusAll
  budget.lookups += mechanisms.lookups
  if (budget.lookups > SPF_LOOKUP_LIMIT) budget.overLimit = true
  const next = mechanisms.redirect ? [mechanisms.redirect] : mechanisms.includes
  for (const child of next) {
    if (budget.overLimit) break
    await expandSpfLookups(child, lookupTxt, seen, budget)
  }
  return {
    lookups: budget.lookups,
    plusAll: budget.plusAll,
    overLimit: budget.overLimit,
    unread: budget.unread,
    record: budget.record,
  }
}

export function parseDmarcRecords(txtRecords: string[]): {
  present: boolean
  record: string | null
  policy: "none" | "quarantine" | "reject" | null
} {
  const record = txtRecords.find((entry) => /^v=dmarc1(?:\s|;|$)/i.test(entry)) ?? null
  if (!record) return { present: false, record: null, policy: null }
  const match = record.match(/\bp=([a-z]+)\b/i)
  const raw = match?.[1]?.toLowerCase() ?? null
  const policy = raw === "none" || raw === "quarantine" || raw === "reject" ? raw : null
  return { present: true, record, policy }
}

const DNSSEC_DS_TYPE = 43

export function countDohDsAnswers(payload: unknown): number {
  if (!payload || typeof payload !== "object") return 0
  const answers = (payload as { Answer?: unknown }).Answer
  if (!Array.isArray(answers)) return 0
  return answers.filter((row) => row && typeof row === "object" && (row as { type?: unknown }).type === DNSSEC_DS_TYPE).length
}

async function lookupDsCount(apex: string): Promise<number> {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(apex)}&type=DS`
  const response = await fetch(url, {
    method: "GET",
    headers: { accept: "application/dns-json", "user-agent": compilerUserAgent() },
    signal: timeLimit(8000),
  })
  if (!response.ok) throw new Error(`doh_http_${response.status}`)
  return countDohDsAnswers(await response.json())
}

export async function runEmailDnsChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const results = createCheckList(ctx)
  const domain = normalizeDomain(ctx.domain)
  const apex = extractApexDomain(domain)
  void base.dns_txt_email_auth

  {
    const item = { ...base.dns_txt_email_auth }
    try {
      const apexTxt = flattenTxt(await resolveTxt(apex).catch(() => []))
      const dmarcTxt = flattenTxt(await resolveTxt(`_dmarc.${apex}`).catch(() => []))
      const mtaStsTxt = flattenTxt(await once(ctx, `txt:_mta-sts.${apex}`, () => resolveTxt(`_mta-sts.${apex}`)).catch(() => []))
      const tlsRptTxt = flattenTxt(await resolveTxt(`_smtp._tls.${apex}`).catch(() => []))
      const mx = await once(ctx, `mx:${apex}`, () => resolveMx(apex)).catch(() => [])
      const spf = parseSpfRecords(apexTxt)
      const dmarc = parseDmarcRecords(dmarcTxt)
      const spfLookups = spf.present
        ? await expandSpfLookups(apex, async (name) => flattenTxt(await resolveTxt(name)))
        : { lookups: 0, plusAll: false, overLimit: false, unread: false, record: null }
      const mtaStsPresent = mtaStsTxt.some((entry) => /v=STSv1/i.test(entry))
      const tlsRptPresent = tlsRptTxt.some((entry) => /v=TLSRPTv1/i.test(entry))
      const issues: string[] = []
      if (!spf.present) issues.push("spf_missing")
      if (spf.present && spfLookups.overLimit) issues.push("spf_lookup_limit")
      if (spf.present && spfLookups.unread) issues.push("spf_include_unread")
      if (spf.present && spfLookups.plusAll) issues.push("spf_plus_all")
      if (!dmarc.present) issues.push("dmarc_missing")
      else if (dmarc.policy === "none") issues.push("dmarc_policy_none")
      if (mx.length > 0 && !mtaStsPresent && !tlsRptPresent) issues.push("mta_sts_tlsrpt_missing")
      item.status = "done"
      item.issueCount = issues.length
      item.severity = issues.length === 0 ? "ok" : "warning"
      item.summary =
        issues.length === 0
          ? "SPF and DMARC are published"
          : !spf.present && !dmarc.present
            ? "SPF and DMARC are missing: mail from this domain can be forged"
            : !dmarc.present
              ? "DMARC is missing: mail from this domain can be forged"
              : dmarc.policy === "none"
                ? "DMARC is present with policy none"
                : issues.includes("spf_lookup_limit")
                  ? "SPF exceeds the RFC 7208 limit of 10 lookups"
                  : issues.includes("spf_include_unread")
                    ? "An SPF include was not read"
                  : issues.includes("spf_plus_all")
                    ? "SPF uses +all, which allows any sender"
                    : issues.includes("mta_sts_tlsrpt_missing")
                      ? "MX present without MTA-STS or TLS-RPT"
                      : "SPF absent"
      item.details = {
        reason: issues[0] ?? "email_auth_ok",
        signalType: issues.length > 0 ? "suspicious_signal" : "informational",
        confidence: "medium",
        queriedDomain: apex,
        spfPresent: spf.present,
        dmarcPresent: dmarc.present,
        dmarcPolicy: dmarc.policy,
        spfLookups: spfLookups.lookups,
        spfPlusAll: spfLookups.plusAll,
        spfUnread: spfLookups.unread,
        mxCount: mx.length,
        mtaStsPresent,
        tlsRptPresent,
        issues,
        dkim: await readDkim(apex),
      }
    } catch (error) {
      item.status = "failed"
      item.issueCount = 1
      item.severity = "warning"
      item.summary = "Email authentication records unavailable"
      item.details = {
        reason: "email_auth_lookup_failed",
        signalType: "technical_failure",
        error: error instanceof Error ? error.message : "Unknown error",
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.dns_mx }
    try {
      let mx: Array<{ exchange: string; priority: number }> = []
      try {
        mx = await once(ctx, `mx:${apex}`, () => resolveMx(apex))
      } catch (error) {
        const code = error && typeof error === "object" && "code" in error ? String(error.code) : ""
        if (code !== "ENODATA" && code !== "ENOTFOUND") throw error
      }
      item.status = "done"
      item.issueCount = 0
      item.severity = "ok"
      item.summary = mx.length ? `MX: ${mx.length}` : "No MX record"
      item.details = {
        reason: mx.length ? "mx_present" : "mx_absent",
        signalType: "informational",
        queriedDomain: apex,
        exchanges: mx.slice(0, 8).map((entry) => entry.exchange),
      }
    } catch (error) {
      item.status = "failed"
      item.issueCount = 0
      item.severity = "ok"
      item.summary = "MX not read"
      item.details = {
        reason: "mx_lookup_failed",
        signalType: "technical_failure",
        error: error instanceof Error ? error.message : "Unknown error",
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.dns_mta_sts }
    try {
      const mtaStsTxt = flattenTxt(await once(ctx, `txt:_mta-sts.${apex}`, () => resolveTxt(`_mta-sts.${apex}`)).catch(() => []))
      const declared = mtaStsTxt.some((entry) => /v=STSv1/i.test(entry))
      let mode: "enforce" | "testing" | "none" | null = null
      let unavailable = false
      if (declared) {
        try {
          const response = await safeScanFetch(`https://mta-sts.${apex}/.well-known/mta-sts.txt`, {
            method: "GET",
            sameOriginOnly: true,
            timeoutMs: 8000,
          })
          if (!response.ok) {
            unavailable = true
            await response.body?.cancel().catch(() => undefined)
          } else {
            mode = parseMtaStsMode(await readLimitedText(response, 16 * 1024))
          }
        } catch {
          unavailable = true
        }
      }
      const assessment = assessMtaSts({ declared, mode, unavailable })
      item.status = "done"
      item.issueCount = assessment.issueCount
      item.severity = assessment.severity
      item.summary = assessment.summary
      item.details = {
        reason: assessment.reason,
        signalType: assessment.signalType,
        queriedDomain: apex,
        declared,
        mode,
      }
    } catch (error) {
      item.status = "failed"
      item.issueCount = 1
      item.severity = "warning"
      item.summary = "MTA-STS unavailable"
      item.details = {
        reason: "mta_sts_policy_unavailable",
        signalType: "technical_failure",
        error: error instanceof Error ? error.message : "Unknown error",
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.dns_caa }
    try {
      const records = await resolveCaa(apex)
      const issuers = records
        .map((entry) => (typeof entry.issue === "string" ? entry.issue : null))
        .filter((value): value is string => Boolean(value))
      const iodef = records
        .map((entry) => (typeof entry.iodef === "string" ? entry.iodef : null))
        .filter((value): value is string => Boolean(value))
      item.status = "done"
      item.issueCount = records.length ? 0 : 1
      item.severity = records.length ? "ok" : "warning"
      item.summary = records.length
        ? `CAA present (${issuers.slice(0, 3).join(", ") || `${records.length} record`})`
        : "No CAA record: any authority may issue certificates"
      item.details = {
        reason: records.length ? "caa_present" : "caa_missing",
        signalType: records.length ? "informational" : "suspicious_signal",
        queriedDomain: apex,
        recordCount: records.length,
        issuers,
        iodef,
      }
    } catch (error) {
      const code = error && typeof error === "object" && "code" in error ? String((error as { code?: string }).code) : ""
      const empty = code === "ENODATA" || code === "ENOTFOUND" || /ENODATA|ENOTFOUND/i.test(error instanceof Error ? error.message : "")
      item.status = "done"
      item.issueCount = empty ? 1 : 1
      item.severity = "warning"
      item.summary = empty
        ? "No CAA record: any authority may issue certificates"
        : "CAA lookup unavailable"
      item.details = {
        reason: empty ? "caa_missing" : "caa_lookup_failed",
        signalType: empty ? "suspicious_signal" : "technical_failure",
        queriedDomain: apex,
        error: empty ? undefined : error instanceof Error ? error.message : code || "Unknown error",
        errorCode: empty ? undefined : code || undefined,
      }
    }
    results.push(item)
  }

  {
    const item = { ...base.dns_dnssec }
    try {
      const dsCount = await lookupDsCount(apex)
      const present = dsCount > 0
      item.status = "done"
      item.issueCount = present ? 0 : 1
      item.severity = present ? "ok" : "warning"
      item.summary = present ? "DNSSEC: DS record present" : "DNSSEC: no DS record on the apex"
      item.details = {
        reason: present ? "dnssec_ds_present" : "dnssec_ds_missing",
        signalType: present ? "informational" : "suspicious_signal",
        queriedDomain: apex,
        dsCount,
      }
    } catch (error) {
      const code = error && typeof error === "object" && "code" in error ? String((error as { code?: string }).code) : ""
      const empty = code === "ENODATA" || code === "ENOTFOUND" || code === "ESERVFAIL"
      item.status = "done"
      item.issueCount = empty ? 1 : 1
      item.severity = "warning"
      item.summary = empty ? "DNSSEC: no DS record on the apex" : "DNSSEC lookup unavailable"
      item.details = {
        reason: empty ? "dnssec_ds_missing" : "dnssec_lookup_failed",
        signalType: empty ? "suspicious_signal" : "technical_failure",
        queriedDomain: apex,
        error: empty ? undefined : error instanceof Error ? error.message : "Unknown error",
      }
    }
    results.push(item)
    const dsReason = item.details?.reason
    const dsPresent = dsReason === "dnssec_ds_present" ? true : dsReason === "dnssec_ds_missing" ? false : null
    results.push(await fillDnssecChainCheck({ ...base.dnssec_validation }, apex, undefined, dsPresent))
  }

  return results
}
