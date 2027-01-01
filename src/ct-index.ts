import { compilerUserAgent } from "./compiler-ua"
import { CT_INDEX_PROVIDER, certBaseline, hostBaseline, isPartialHosts, type PreviousCt } from "./ct-history"
import { normalizeHost, sameCertId } from "./crtsh"
import { timeLimit } from "./scan-scope"

/** An index of the public CT logs run by whoever runs the core. It knows only what was logged after it started. */
export type CtIndexAccess = { url: string; token?: string }

const TIMEOUT_MS = 10_000
const DAY_MS = 24 * 60 * 60 * 1000
/** An index never forgets an expired certificate, so the full archive is read again from outside once a week. */
const FULL_READ_EVERY_MS = 7 * DAY_MS
const NAME_LIMIT = 10_000
const CERT_CAP = 20
const DATES_CAP = 200

// On the process, not in this module: a bundler may load the module more than once.
const ACCESS = Symbol.for("nyaack.ct-index")
const store = globalThis as { [ACCESS]?: () => CtIndexAccess | null }

/** Asked at every scan, so a process that loads its environment late is still configured. */
export function configureCtIndex(access: () => CtIndexAccess | null): void {
  store[ACCESS] = access
}

export function ctIndexAccess(): CtIndexAccess | null {
  return store[ACCESS]?.() ?? null
}

type Row = Record<string, unknown>

function rows(value: unknown): Row[] {
  if (!Array.isArray(value)) throw new Error("ct_index_bad_json")
  return value.filter((row): row is Row => Boolean(row) && typeof row === "object")
}

function dates(value: unknown): Record<string, string> {
  const entries = value && typeof value === "object" ? Object.entries(value as Row) : []
  return Object.fromEntries(entries.filter((entry): entry is [string, string] => typeof entry[1] === "string"))
}

function newestFirst(value: Record<string, string>): Record<string, string> {
  return Object.fromEntries(
    Object.entries(value)
      .sort((a, b) => Date.parse(b[1]) - Date.parse(a[1]))
      .slice(0, DATES_CAP)
  )
}

async function ask(path: string, query: Record<string, string>): Promise<{ body: Row; since: string }> {
  const access = ctIndexAccess()
  if (!access) throw new Error("ct_index_off")
  let response: Response
  try {
    response = await fetch(`${access.url.replace(/\/+$/, "")}${path}?${new URLSearchParams(query)}`, {
      headers: {
        accept: "application/json",
        "user-agent": compilerUserAgent(),
        ...(access.token ? { authorization: `Bearer ${access.token}` } : {}),
      },
      // A redirect would carry the key to another place.
      redirect: "error",
      signal: timeLimit(TIMEOUT_MS),
    })
  } catch {
    throw new Error("ct_index_unreachable")
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined)
    throw new Error(`ct_index_http_${response.status}`)
  }
  const body = (await response.json().catch(() => null)) as Row | null
  const coverage = body?.coverage as Row | undefined
  if (!body || typeof coverage?.since !== "string") throw new Error("ct_index_bad_json")
  // A list with a hole would say "nothing new" when it does not know.
  if (coverage.current !== true) throw new Error("ct_index_late")
  if (body.truncated === true) throw new Error("ct_index_truncated")
  return { body, since: coverage.since }
}

/** Tells the index which domains need every single log entry kept. The list replaces the one before. */
export async function keepEveryEntry(domains: string[]): Promise<void> {
  const access = ctIndexAccess()
  if (!access) return
  const response = await fetch(`${access.url.replace(/\/+$/, "")}/v1/watch`, {
    method: "PUT",
    headers: {
      "content-type": "application/json",
      "user-agent": compilerUserAgent(),
      ...(access.token ? { authorization: `Bearer ${access.token}` } : {}),
    },
    body: JSON.stringify({ domains }),
    redirect: "error",
    signal: timeLimit(TIMEOUT_MS),
  }).catch(() => null)
  await response?.body?.cancel().catch(() => undefined)
  if (!response?.ok) throw new Error(response ? `ct_index_http_${response.status}` : "ct_index_unreachable")
}

/** Where the news must start: a day before the last read, so a slow log leaves no gap. */
function newsFrom(readAt: string | null): string {
  const at = readAt ? Date.parse(readAt) : Number.NaN
  if (!Number.isFinite(at)) throw new Error("ct_index_no_baseline")
  return new Date(at - DAY_MS).toISOString().replace(/\.\d+Z$/, "Z")
}

function mustReachBackTo(from: string, since: string): void {
  if (!(Date.parse(since) <= Date.parse(from))) throw new Error("ct_index_too_short")
}

/** When the archive behind a stored row was last read in full from outside. */
export function fullReadAt(details: Row | null | undefined): string | null {
  // A carried baseline means the last read from outside failed or was partial.
  if (!details || details.baseline || isPartialHosts(details)) return null
  const value = details.provider === CT_INDEX_PROVIDER ? details.fullReadAt : details.readAt
  return typeof value === "string" ? value : null
}

export function archiveIsFresh(details: Row | null | undefined, now = Date.now()): boolean {
  const at = fullReadAt(details)
  return at !== null && now - Date.parse(at) < FULL_READ_EVERY_MS
}

export type IndexHosts = { hosts: string[]; hostSince: Record<string, string>; fullReadAt: string | null; indexSince: string }

function hostRows(body: Row, apex: string): Array<{ host: string; at: string }> {
  return rows(body.names).flatMap((row) => {
    const host = normalizeHost(String(row.name ?? ""))
    const inside = host !== null && (host === apex || host.endsWith(`.${apex}`))
    return inside && typeof row.firstSeen === "string" ? [{ host, at: row.firstSeen }] : []
  })
}

/** The last full list plus every host logged since. */
export async function indexHosts(apex: string, previous: PreviousCt["subdomains"]): Promise<IndexHosts> {
  const baseline = hostBaseline(previous)
  // A partial list with no full one behind it cannot be completed by the news alone.
  if (!baseline || (isPartialHosts(previous) && !previous?.baseline)) throw new Error("ct_index_no_baseline")
  const from = newsFrom(baseline.readAt)
  const { body, since } = await ask("/v1/names", { domain: apex, since: from, limit: String(NAME_LIMIT) })
  mustReachBackTo(from, since)
  const known = new Set(baseline.values)
  const hostSince = dates(previous?.hostSince)
  const added: string[] = []
  for (const { host, at } of hostRows(body, apex)) {
    if (known.has(host)) continue
    known.add(host)
    added.push(host)
    hostSince[host] = at
  }
  return {
    hosts: [...added, ...baseline.values],
    hostSince: newestFirst(hostSince),
    fullReadAt: fullReadAt(previous),
    indexSince: since,
  }
}

/** What the index alone knows. Only for a first scan with every archive down, and the report says from when. */
export async function recentHosts(apex: string): Promise<IndexHosts> {
  const { body, since } = await ask("/v1/names", { domain: apex, limit: String(NAME_LIMIT) })
  const found = hostRows(body, apex)
  return {
    hosts: [...new Set(found.map((row) => row.host))],
    hostSince: newestFirst(Object.fromEntries(found.map((row) => [row.host, row.at]))),
    fullReadAt: null,
    indexSince: since,
  }
}

export type IndexCerts = {
  certIds: string[]
  certIssuedAt: Record<string, string>
  /** When the log took the certificate. An issuer can write an older start date, not an older log entry. */
  certSeenAt: Record<string, string>
  fullReadAt: string | null
}

/** The last known certificates of one host plus every one logged since. */
export async function indexCerts(host: string, previous: PreviousCt["watch"]): Promise<IndexCerts> {
  const baseline = certBaseline(previous)
  if (!baseline) throw new Error("ct_index_no_baseline")
  const from = newsFrom(baseline.readAt)
  const { body, since } = await ask("/v1/certificates", { domain: host, since: from, exact: "true" })
  mustReachBackTo(from, since)
  // A certificate the log did not give back could be the one that matters.
  if (body.unread !== 0) throw new Error("ct_index_unread")
  const known = new Set(baseline.values.map(sameCertId))
  const issued = dates(previous?.certIssuedAt)
  const seen = dates(previous?.certSeenAt)
  const added: Array<{ id: string; at: string }> = []
  for (const row of rows(body.certificates)) {
    const id = sameCertId(String(row.serial ?? ""))
    if (!id || typeof row.firstSeen !== "string" || known.has(id)) continue
    known.add(id)
    added.push({ id, at: row.firstSeen })
    seen[id] = row.firstSeen
    if (typeof row.notBefore === "string") issued[id] = row.notBefore
  }
  added.sort((a, b) => Date.parse(b.at) - Date.parse(a.at))
  const certIds = [...added.map((row) => row.id), ...baseline.values].slice(0, CERT_CAP)
  const kept = (value: Record<string, string>) => Object.fromEntries(certIds.flatMap((id) => (value[id] ? [[id, value[id]]] : [])))
  return { certIds, certIssuedAt: kept(issued), certSeenAt: kept(seen), fullReadAt: fullReadAt(previous) }
}
