import { createCheckList } from "./progress"
import { originUrl } from "./utils"
import { readLimitedText } from "../limited-text"
import { assertSafeScanUrl, safeScanFetch } from "../security"
import type { ScanCheckResult, ScanRuntimeContext } from "../types"
import { isSitemapDocumentUrl } from "../sitemap-url"
import { normalizeTargetUrl } from "../validation"

export { isSitemapDocumentUrl }

export const SITEMAP_URL_CAP = 30
const SITEMAP_DOC_CAP = 4
const SITEMAP_BODY_LIMIT = 64_000

export function parseRobotsSitemapUrls(robots: string): string[] {
  const urls: string[] = []
  for (const line of robots.split(/\r?\n/)) {
    const match = /^\s*sitemap:\s*(\S+)/i.exec(line)
    if (match?.[1]) urls.push(match[1].trim())
  }
  return urls
}

export function parseSitemapLocs(xml: string): string[] {
  const locs: string[] = []
  for (const match of xml.matchAll(/<loc>\s*([^<]+)\s*<\/loc>/gi)) {
    const raw = match[1]?.trim()
    if (raw) locs.push(raw.replace(/&amp;/g, "&"))
  }
  return locs
}

export function isSitemapIndexXml(xml: string): boolean {
  return /<sitemapindex\b/i.test(xml)
}

function asHttpUrl(raw: string, base: string): string | null {
  try {
    const resolved = new URL(raw, base).toString()
    return normalizeTargetUrl(resolved)
  } catch {
    return null
  }
}

async function fetchText(url: string): Promise<string> {
  await assertSafeScanUrl(url)
  const response = await safeScanFetch(url, {
    method: "GET",
    headers: { accept: "application/xml,text/xml,text/plain;q=0.9,*/*;q=0.8" },
  })
  if (response.status < 200 || response.status >= 400) {
    await response.body?.cancel().catch(() => undefined)
    return ""
  }
  const type = (response.headers.get("content-type") ?? "").toLowerCase()
  if (type.includes("gzip") || type.includes("octet-stream")) {
    await response.body?.cancel().catch(() => undefined)
    return ""
  }
  return readLimitedText(response, SITEMAP_BODY_LIMIT)
}

export type SitemapInventory = {
  urls: string[]
  urlsSeenList: string[]
  documents: string[]
  unopenedDocuments: string[]
  urlsSeen: number
  truncated: boolean
}

export async function collectSitemapInventory(origin: string): Promise<SitemapInventory> {
  const seenDocs = new Set<string>()
  const seenUrls = new Set<string>()
  const documents: string[] = []
  const unopenedDocuments: string[] = []
  const urls: string[] = []
  const urlsSeenList: string[] = []
  const queue: string[] = []
  let urlsSeen = 0

  const robotsUrl = new URL("/robots.txt", origin).toString()
  try {
    const robots = await fetchText(robotsUrl)
    for (const raw of parseRobotsSitemapUrls(robots)) {
      const url = asHttpUrl(raw, origin)
      if (url) queue.push(url)
    }
  } catch {
    /* robots optional */
  }

  const fallback = asHttpUrl("/sitemap.xml", origin)
  if (fallback) queue.push(fallback)

  const rememberUnopened = (url: string) => {
    if (!unopenedDocuments.includes(url) && !documents.includes(url)) unopenedDocuments.push(url)
  }

  while (queue.length > 0 && documents.length < SITEMAP_DOC_CAP) {
    const docUrl = queue.shift()
    if (!docUrl || seenDocs.has(docUrl)) continue
    seenDocs.add(docUrl)
    let body = ""
    try {
      body = await fetchText(docUrl)
    } catch {
      continue
    }
    if (!body.trim() || body.trimStart().startsWith("<!")) continue
    documents.push(docUrl)
    const locs = parseSitemapLocs(body)
    const index = isSitemapIndexXml(body)
    for (const loc of locs) {
      const url = asHttpUrl(loc, docUrl)
      if (!url || seenDocs.has(url) || documents.includes(url)) continue
      if ((index || isSitemapDocumentUrl(url)) && isSitemapDocumentUrl(url)) {
        if (queue.includes(url)) continue
        if (documents.length + queue.length < SITEMAP_DOC_CAP) {
          queue.push(url)
        } else {
          rememberUnopened(url)
        }
        continue
      }
      if (seenUrls.has(url)) continue
      seenUrls.add(url)
      urlsSeen += 1
      urlsSeenList.push(url)
      if (urls.length < SITEMAP_URL_CAP) urls.push(url)
    }
  }

  for (const leftover of queue) {
    if (!seenDocs.has(leftover)) rememberUnopened(leftover)
  }

  const unopened = unopenedDocuments.filter((url) => !documents.includes(url))
  return {
    urls,
    urlsSeenList,
    documents,
    unopenedDocuments: unopened,
    urlsSeen,
    truncated: urlsSeen > urls.length || unopened.length > 0,
  }
}

export async function runSitemapChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const results = createCheckList(ctx)
  const item = { ...base.content_sitemap_inventory }
  if (ctx.includeSitemap === false) {
    item.status = "done"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = "The sitemap inventory is not part of a guest scan"
    item.details = {
      reason: "sitemap_skipped_tier",
      signalType: "informational",
      confidence: "low",
    }
    results.push(item)
    return results
  }

  try {
    const origin = originUrl(ctx)
    const inventory = await collectSitemapInventory(origin)
    item.status = "done"
    item.issueCount = 0
    item.severity = "ok"
    item.summary =
      inventory.urls.length === 0
        ? "No URL in the sitemap (cap 30, list only)"
        : inventory.truncated
          ? `Sitemap: ${inventory.urls.length} URLs named of ${inventory.urlsSeen} seen (cap ${SITEMAP_URL_CAP}, pages not fetched)`
          : `Sitemap: ${inventory.urls.length} URLs named (cap ${SITEMAP_URL_CAP}, pages not fetched)`
    item.details = {
      reason: inventory.urls.length ? "sitemap_inventory_named" : "sitemap_inventory_empty",
      signalType: "informational",
      urls: inventory.urls,
      urlsSeenList: inventory.urlsSeenList,
      documents: inventory.documents,
      unopenedDocuments: inventory.unopenedDocuments,
      urlsSeen: inventory.urlsSeen,
      truncated: inventory.truncated,
      cap: SITEMAP_URL_CAP,
      documentCap: SITEMAP_DOC_CAP,
    }
  } catch (error) {
    item.status = "failed"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = "Sitemap inventory unavailable"
    item.details = {
      reason: "sitemap_lookup_failed",
      signalType: "technical_failure",
      error: error instanceof Error ? error.message : "Unknown error",
    }
  }
  results.push(item)
  return results
}
