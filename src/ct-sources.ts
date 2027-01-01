import { lookupCertSpotter } from "./certspotter"
import { CRTSH_CAP, ctDeadline, lookupCrtshCerts, lookupCrtshHosts, normalizeHost, type CrtshLookup } from "./crtsh"
import { CT_INDEX_PROVIDER, type PreviousCt } from "./ct-history"
import { archiveIsFresh, ctIndexAccess, indexCerts, indexHosts, recentHosts, type IndexHosts } from "./ct-index"
import { scanSignal } from "./scan-scope"
import { services } from "./services"
import { extractApexDomain } from "./validation"

export type CtProvider = "cert_spotter" | "crtsh" | typeof CT_INDEX_PROVIDER

/** How long the first source has before the second is asked too. */
const BACKUP_AFTER_MS = 8_000

/** First complete answer wins. The backup starts when the first fails, or when it is slow. */
export function firstAnswer<T>(first: () => Promise<T>, backup: () => Promise<T>, afterMs = BACKUP_AFTER_MS): Promise<T> {
  return new Promise((resolve, reject) => {
    const errors: string[] = []
    let backupStarted = false
    const fail = (error: unknown) => {
      errors.push(error instanceof Error ? error.message : "ct_failed")
      if (errors.length === 2) reject(new Error(errors.join("; ")))
    }
    const startBackup = () => {
      if (backupStarted) return
      backupStarted = true
      clearTimeout(timer)
      backup().then(resolve, fail)
    }
    const timer = setTimeout(startBackup, afterMs)
    first().then(
      (value) => {
        clearTimeout(timer)
        backupStarted = true
        resolve(value)
      },
      (error) => {
        fail(error)
        startBackup()
      }
    )
  })
}

/** Cert Spotter, with crt.sh behind it when whoever runs the scan allows it. */
function askArchives<T>(certSpotter: () => Promise<T>, crtsh: () => Promise<T>): Promise<T> {
  return services().crtSh ? firstAnswer(certSpotter, crtsh) : certSpotter()
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : "ct_failed"
}

/** News from the index while the archive behind it is recent. Otherwise the outside archives, with the index in reserve. */
async function indexOrOutside<T>(fresh: boolean, index: () => Promise<T>, outside: () => Promise<T>, full: (value: T) => boolean): Promise<T> {
  if (!ctIndexAccess()) return outside()
  if (fresh) {
    try {
      return await index()
    } catch {
      scanSignal()?.throwIfAborted()
      return outside()
    }
  }
  let partial: T | null = null
  let reason = ""
  try {
    const value = await outside()
    if (full(value)) return value
    partial = value
  } catch (error) {
    scanSignal()?.throwIfAborted()
    reason = messageOf(error)
  }
  try {
    return await index()
  } catch (error) {
    scanSignal()?.throwIfAborted()
    if (partial) return partial
    throw new Error(`${reason}; ${messageOf(error)}`)
  }
}

export type CtHosts = CrtshLookup & {
  provider: CtProvider
  /** When the archive behind an index answer was last read in full from outside. */
  fullReadAt?: string | null
  /** Set when the list holds only what was logged since this moment. */
  recentSince?: string
}

function previousOf(cache: Map<string, unknown>): PreviousCt {
  return (cache.get("ct.previous") as PreviousCt | undefined) ?? {}
}

function fromIndex(apex: string, value: IndexHosts): CtHosts {
  return {
    hosts: value.hosts.slice(0, CRTSH_CAP),
    hostsSeen: value.hosts.length,
    hostsSeenList: value.hosts,
    hostSince: value.hostSince,
    queried: apex,
    query: `%.${apex}`,
    wildcardFailed: false,
    source: "remote_api",
    provider: CT_INDEX_PROVIDER,
    fullReadAt: value.fullReadAt,
  }
}

/** Two checks need this list, and one scan asks once. */
export function lookupCtHosts(cache: Map<string, unknown>, domain: string): Promise<CtHosts> {
  const key = `ct.hosts.work:${domain}`
  const known = cache.get(key) as Promise<CtHosts> | undefined
  if (known) return known
  const work = readCtHosts(cache, domain)
  cache.set(key, work)
  return work
}

async function readCtHosts(cache: Map<string, unknown>, domain: string): Promise<CtHosts> {
  const apex = extractApexDomain(domain)
  const previous = previousOf(cache).subdomains
  try {
    return await indexOrOutside(
      archiveIsFresh(previous),
      async () => fromIndex(apex, await indexHosts(apex, previous)),
      () => outsideHosts(cache, domain),
      (value) => !value.wildcardFailed
    )
  } catch (error) {
    scanSignal()?.throwIfAborted()
    if (!ctIndexAccess()) throw error
    const recent = await recentHosts(apex).catch(() => null)
    // No recent name says nothing about the years before, so an empty answer stays unread.
    if (!recent || recent.hosts.length === 0) throw error
    return { ...fromIndex(apex, recent), recentSince: recent.indexSince }
  }
}

function outsideHosts(cache: Map<string, unknown>, domain: string): Promise<CtHosts> {
  const apex = extractApexDomain(domain)
  const deadline = ctDeadline(cache)
  return askArchives<CtHosts>(
    async () => {
      const { value, cached } = await lookupCertSpotter(apex, domain, deadline)
      return {
        hosts: value.hosts.slice(0, CRTSH_CAP),
        hostsSeen: value.hosts.length,
        hostsSeenList: value.hosts,
        hostSince: value.hostSince,
        queried: apex,
        query: `%.${apex}`,
        wildcardFailed: false,
        source: cached ? "cache" : "remote_api",
        provider: "cert_spotter",
      }
    },
    async () => ({ ...(await lookupCrtshHosts(cache, domain)), provider: "crtsh" })
  )
}

export type CtCerts = {
  certIds: string[]
  certIssuedAt: Record<string, string>
  certSeenAt?: Record<string, string>
  provider: CtProvider
  fullReadAt?: string | null
}

export function lookupCtCerts(cache: Map<string, unknown>, domain: string): Promise<CtCerts> {
  const host = normalizeHost(domain)
  if (!host) return Promise.resolve({ certIds: [], certIssuedAt: {}, provider: "crtsh" })
  const previous = previousOf(cache).watch
  return indexOrOutside<CtCerts>(
    archiveIsFresh(previous),
    async () => ({ ...(await indexCerts(host, previous)), provider: CT_INDEX_PROVIDER }),
    () => outsideCerts(cache, host),
    () => true
  )
}

function outsideCerts(cache: Map<string, unknown>, host: string): Promise<CtCerts> {
  const deadline = ctDeadline(cache)
  return askArchives<CtCerts>(
    async () => {
      const { value } = await lookupCertSpotter(extractApexDomain(host), host, deadline)
      return { certIds: value.certIds, certIssuedAt: value.certIssuedAt, provider: "cert_spotter" }
    },
    async () => {
      const value = await lookupCrtshCerts(cache, host)
      return { certIds: value?.certIds ?? [], certIssuedAt: value?.certIssuedAt ?? {}, provider: "crtsh" }
    }
  )
}
