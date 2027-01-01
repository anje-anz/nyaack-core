import { isSitemapDocumentUrl } from "./sitemap-url"
import type { OriginPortrait } from "./portrait"
import type { ScanCheckResult, ScanMode } from "./types"
import {
  extractApexDomain,
  extractHostnameFromInput,
  normalizeTargetUrl,
  registrableRelation,
  targetPathname,
  type RegistrableRelation,
} from "./validation"

export type NamedNeighborSource = "redirect" | "ct" | "sitemap"
export type NamedNeighborKind = "host" | "route"

export type NamedNeighbor = {
  id: string
  label: string
  compileUrl: string
  source: NamedNeighborSource
  kind: NamedNeighborKind
  relation: RegistrableRelation
  registrable: string
}

export type CtCoverage = "pending" | "skipped" | "unread" | "apex_only" | "recent" | "sampled" | "empty"

export type ConstellationNode = {
  id: string
  kind: "compiled" | "named"
  label: string
  compileUrl: string
  source?: NamedNeighborSource
  relation?: RegistrableRelation
}

export type ConstellationEdge = {
  from: string
  to: string
  kind: "redirect" | "ct" | "sitemap"
}

/** Matches the crt.sh sample. The list is the index; the orbit draws fewer. */
const CT_LIST_CAP = 50
const ORBIT_DRAW_CAP = 20

function reasonOf(check: ScanCheckResult | undefined): string {
  return typeof check?.details?.reason === "string" ? check.details.reason : ""
}

function compiledUrl(portrait: OriginPortrait): string {
  return normalizeTargetUrl(portrait.targetUrl) || portrait.targetUrl
}

function hostOf(url: string): string {
  return extractHostnameFromInput(url) || url
}

function asCompileUrl(raw: string): string | null {
  const normalized = normalizeTargetUrl(raw)
  if (!normalized) return null
  try {
    const parsed = new URL(normalized)
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null
    return normalized
  } catch {
    return null
  }
}

function neighborKind(compileUrl: string): NamedNeighborKind {
  const path = targetPathname(compileUrl)
  if (path !== "/" && path !== "") return "route"
  return "host"
}

function annotate(compileUrl: string, source: NamedNeighborSource, compiledHost: string): NamedNeighbor {
  const labelHost = hostOf(compileUrl)
  const registrable = extractApexDomain(labelHost)
  const kind = neighborKind(compileUrl)
  return {
    id: `${source}:${compileUrl}`,
    label: kind === "route" || source === "sitemap" ? compileUrl.replace(/^https?:\/\//, "") : labelHost,
    compileUrl,
    source,
    kind,
    relation: registrableRelation(compiledHost, labelHost),
    registrable,
  }
}

function chainUrls(check: ScanCheckResult | undefined): string[] {
  const chain = check?.details?.chain
  if (!Array.isArray(chain)) return []
  const urls: string[] = []
  for (const step of chain) {
    if (!step || typeof step !== "object") continue
    const url = (step as { url?: unknown }).url
    if (typeof url === "string") urls.push(url)
  }
  return urls
}

function stringList(check: ScanCheckResult | undefined, key: string): string[] {
  const value = check?.details?.[key]
  if (!Array.isArray(value)) return []
  return value.filter((item): item is string => typeof item === "string" && item.trim().length > 0)
}

export function namedNeighbors(input: {
  checks: ScanCheckResult[]
  portrait: OriginPortrait
  scanMode: ScanMode | null
}): NamedNeighbor[] {
  const compiled = compiledUrl(input.portrait)
  const compiledHost = hostOf(compiled)
  const seen = new Set<string>([compiled])
  const out: NamedNeighbor[] = []

  const redirect = input.checks.find((check) => check.id === "redirect_chain")
  for (const raw of chainUrls(redirect)) {
    const compileUrl = asCompileUrl(raw)
    if (!compileUrl || seen.has(compileUrl)) continue
    seen.add(compileUrl)
    out.push(annotate(compileUrl, "redirect", compiledHost))
  }

  const skipCt =
    input.scanMode === "passive"
    || reasonOf(input.checks.find((check) => check.id === "dns_ct_subdomains")).includes("ct_skipped")
  if (!skipCt) {
    const ct = input.checks.find((check) => check.id === "dns_ct_subdomains")
    let added = 0
    for (const host of stringList(ct, "hosts")) {
      if (added >= CT_LIST_CAP) break
      const compileUrl = asCompileUrl(`https://${host.replace(/^\*\./, "")}/`)
      if (!compileUrl || seen.has(compileUrl)) continue
      seen.add(compileUrl)
      out.push(annotate(compileUrl, "ct", compiledHost))
      added += 1
    }
  }

  const skipSitemap =
    input.scanMode === "passive"
    || reasonOf(input.checks.find((check) => check.id === "content_sitemap_inventory")).includes("sitemap_skipped")
  if (!skipSitemap) {
    const sitemap = input.checks.find((check) => check.id === "content_sitemap_inventory")
    for (const raw of stringList(sitemap, "urls")) {
      if (isSitemapDocumentUrl(raw)) continue
      const compileUrl = asCompileUrl(raw)
      if (!compileUrl || seen.has(compileUrl) || isSitemapDocumentUrl(compileUrl)) continue
      seen.add(compileUrl)
      out.push(annotate(compileUrl, "sitemap", compiledHost))
    }
  }

  return out
}

export function faceNeighbors(neighbors: NamedNeighbor[]): NamedNeighbor[] {
  return neighbors.filter((item) => item.source !== "sitemap")
}

/** Orbit prefers sitemap routes. Certificate hosts stay on the star only when no route was named. */
export function constellationNeighbors(neighbors: NamedNeighbor[]): NamedNeighbor[] {
  const redirects = neighbors.filter((item) => item.source === "redirect")
  const routes = neighbors.filter((item) => item.source === "sitemap")
  if (routes.length > 0) return [...redirects, ...routes]
  return faceNeighbors(neighbors)
}

export function countNamedBySource(neighbors: NamedNeighbor[]): {
  redirect: number
  ct: number
  sitemap: number
} {
  const counts = { redirect: 0, ct: 0, sitemap: 0 }
  for (const neighbor of neighbors) {
    counts[neighbor.source] += 1
  }
  return counts
}

export function countNamedInventory(neighbors: NamedNeighbor[]): {
  hosts: number
  routes: number
  otherRegistrable: number
} {
  const counts = { hosts: 0, routes: 0, otherRegistrable: 0 }
  for (const neighbor of neighbors) {
    if (neighbor.kind === "route") counts.routes += 1
    else counts.hosts += 1
    if (neighbor.relation === "other_registrable") counts.otherRegistrable += 1
  }
  return counts
}

export function ctCoverage(checks: ScanCheckResult[], scanMode: ScanMode | null): CtCoverage {
  if (scanMode === "passive") return "skipped"
  const ct = checks.find((check) => check.id === "dns_ct_subdomains")
  if (!ct || ct.status === "pending" || ct.status === "active") return "pending"
  const reason = reasonOf(ct)
  if (reason.includes("ct_skipped")) return "skipped"
  if (ct.status === "failed" || reason === "ct_lookup_failed") return "unread"
  if (reason === "ct_hosts_apex_only") return "apex_only"
  if (reason === "ct_hosts_recent") return "recent"
  if (reason === "ct_hosts_empty") return "empty"
  return "sampled"
}

export function neighborMatchesQuery(neighbor: NamedNeighbor, query: string): boolean {
  const needle = query.trim().toLowerCase()
  if (!needle) return true
  return (
    neighbor.label.toLowerCase().includes(needle)
    || neighbor.compileUrl.toLowerCase().includes(needle)
    || neighbor.registrable.toLowerCase().includes(needle)
  )
}

const CONSTELLATION_WAIT_IDS = ["dns_ct_subdomains", "content_sitemap_inventory"] as const

export function constellationNamedPending(
  checks: ScanCheckResult[],
  scanMode: ScanMode | null
): boolean {
  if (scanMode === "passive") return false
  return CONSTELLATION_WAIT_IDS.some((id) => {
    const check = checks.find((item) => item.id === id)
    return check?.status === "pending" || check?.status === "active"
  })
}

export function constellationGraph(input: {
  portrait: OriginPortrait
  neighbors: NamedNeighbor[]
}): { nodes: ConstellationNode[]; edges: ConstellationEdge[] } {
  const compiled = compiledUrl(input.portrait)
  const compiledId = `compiled:${compiled}`
  const nodes: ConstellationNode[] = [
    {
      id: compiledId,
      kind: "compiled",
      label: hostOf(compiled),
      compileUrl: compiled,
    },
  ]
  const edges: ConstellationEdge[] = []
  const named = [
    ...input.neighbors.filter((item) => item.source === "redirect"),
    ...input.neighbors.filter((item) => item.source === "sitemap").slice(0, ORBIT_DRAW_CAP),
    ...input.neighbors.filter((item) => item.source === "ct").slice(0, ORBIT_DRAW_CAP),
  ]
  let redirectPrev = compiledId
  for (const neighbor of named) {
    nodes.push({
      id: neighbor.id,
      kind: "named",
      label: neighbor.label,
      compileUrl: neighbor.compileUrl,
      source: neighbor.source,
      relation: neighbor.relation,
    })
    if (neighbor.source === "redirect") {
      edges.push({
        from: redirectPrev,
        to: neighbor.id,
        kind: "redirect",
      })
      redirectPrev = neighbor.id
    } else {
      edges.push({
        from: compiledId,
        to: neighbor.id,
        kind: neighbor.source,
      })
    }
  }
  return { nodes, edges }
}
