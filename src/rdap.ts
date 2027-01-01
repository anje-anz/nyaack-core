import { compilerUserAgent } from "./compiler-ua"
import { timeLimit } from "./scan-scope"

export type RdapService = { tlds: string[]; bases: string[] }

type RdapBody = {
  status?: string[]
  entities?: Array<{ roles?: string[]; vcardArray?: unknown[] }>
  events?: Array<{ eventAction?: string; eventDate?: string }>
}

const BOOTSTRAP_TTL_MS = 24 * 60 * 60 * 1000
let bootstrapCache: { at: number; services: RdapService[] } | null = null

/** IANA RDAP bootstrap: services are [tld list, base URL list]. */
export function parseRdapBootstrap(payload: unknown): RdapService[] {
  const services = payload && typeof payload === "object" ? (payload as { services?: unknown }).services : null
  if (!Array.isArray(services)) return []
  const parsed: RdapService[] = []
  for (const row of services) {
    if (!Array.isArray(row) || row.length < 2) continue
    const tlds = Array.isArray(row[0]) ? row[0].filter((item): item is string => typeof item === "string") : []
    const bases = Array.isArray(row[1]) ? row[1].filter((item): item is string => typeof item === "string") : []
    if (tlds.length === 0 || bases.length === 0) continue
    parsed.push({
      tlds: tlds.map((tld) => tld.toLowerCase()),
      bases,
    })
  }
  return parsed
}

/** Longest matching suffix wins: co.uk before uk. */
export function rdapBasesForName(services: readonly RdapService[], domain: string): string[] {
  const labels = domain.toLowerCase().split(".").filter(Boolean)
  for (let size = labels.length - 1; size >= 1; size -= 1) {
    const suffix = labels.slice(-size).join(".")
    const hit = services.find((service) => service.tlds.includes(suffix))
    if (hit) return hit.bases
  }
  return []
}

export function rdapDomainUrl(base: string, domain: string): string {
  const root = base.endsWith("/") ? base : `${base}/`
  return new URL(`domain/${domain}`, root).toString()
}

async function loadBootstrap(): Promise<RdapService[]> {
  if (bootstrapCache && Date.now() - bootstrapCache.at < BOOTSTRAP_TTL_MS) return bootstrapCache.services
  const response = await fetch("https://data.iana.org/rdap/dns.json", {
    headers: { accept: "application/json", "user-agent": compilerUserAgent() },
    signal: timeLimit(8_000),
  })
  if (!response.ok) return bootstrapCache?.services ?? []
  const services = parseRdapBootstrap(await response.json())
  bootstrapCache = { at: Date.now(), services }
  return services
}

async function readJson(url: string): Promise<{ status: number; data: RdapBody | null }> {
  const response = await fetch(url, {
    headers: { accept: "application/rdap+json, application/json", "user-agent": compilerUserAgent() },
    signal: timeLimit(8_000),
  })
  if (!response.ok) return { status: response.status, data: null }
  return { status: response.status, data: (await response.json()) as RdapBody }
}

/** Public redirector first. On 403 or 429, the registry named by IANA. */
export async function fetchRdapDomain(domain: string): Promise<{ status: number; data: RdapBody | null }> {
  let first: { status: number; data: RdapBody | null } = { status: 0, data: null }
  try {
    first = await readJson(`https://rdap.org/domain/${domain}`)
    if (first.data) return first
  } catch {
    first = { status: 0, data: null }
  }
  if (first.status !== 0 && first.status !== 403 && first.status !== 429 && first.status < 500) return first
  try {
    const bases = rdapBasesForName(await loadBootstrap(), domain)
    for (const base of bases) {
      const next = await readJson(rdapDomainUrl(base, domain))
      if (next.data) return next
      if (next.status) first = next
    }
  } catch {
    return first
  }
  return first
}
