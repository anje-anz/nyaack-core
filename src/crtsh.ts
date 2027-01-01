import { compilerUserAgent } from "./compiler-ua"
import { untilStopped } from "./scan-scope"
import { extractApexDomain } from "./validation"

const CRTSH_CACHE_TTL_MS = 30 * 60 * 1000
const CRTSH_CACHE_CAP = 100
export const CRTSH_CAP = 50
/** All CT questions of one scan share this time. Past it, the check says unavailable and the scan goes on. */
export const CT_BUDGET_MS = 60_000
const CRTSH_TIMEOUT_MS = 30_000
const CRTSH_ATTEMPTS = 4
const CRTSH_PARALLEL = 2
const CRTSH_PAUSE_AFTER = 4
const CRTSH_PAUSE_MS = 2 * 60 * 1000

export type CrtshLookup = {
  hosts: string[]
  hostsSeen: number
  hostsSeenList: string[]
  queried: string
  query: string
  wildcardFailed: boolean
  hostSince: Record<string, string>
  source: "remote_api" | "cache"
}

export type CtAnswer = {
  hosts: string[]
  /** First issuance seen per host, newest hosts first, capped. */
  hostSince: Record<string, string>
  certIds: string[]
  certIssuedAt: Record<string, string>
}

const HOST_DATES_CAP = 200

export function normalizeHost(raw: string): string | null {
  const host = raw.trim().toLowerCase().replace(/\.$/, "")
  if (!host || host.includes("*") || host.includes(" ") || host.length > 253) return null
  if (!host.includes(".")) return null
  if (!/^[a-z0-9.-]+$/i.test(host)) return null
  return host
}

export function parseCrtshHosts(payload: unknown, apex: string, cap = CRTSH_CAP): string[] {
  const suffix = `.${apex.toLowerCase()}`
  const apexLower = apex.toLowerCase()
  const hosts = new Set<string>()
  if (!Array.isArray(payload)) return []
  for (const row of payload) {
    if (!row || typeof row !== "object") continue
    const record = row as { common_name?: unknown; name_value?: unknown }
    const blob = [record.common_name, record.name_value]
      .filter((value): value is string => typeof value === "string")
      .join("\n")
    for (const part of blob.split(/[\n,]+/)) {
      const host = normalizeHost(part)
      if (!host) continue
      if (host === apexLower || host.endsWith(suffix)) hosts.add(host)
    }
  }
  return [...hosts].slice(0, cap)
}

export function newHostsVsPrevious(current: string[], previous: string[]): string[] {
  const seen = new Set(previous.map((host) => host.toLowerCase()))
  return current.filter((host) => !seen.has(host.toLowerCase()))
}

const CERT_ID_CAP = 20

function rowNames(row: { common_name?: unknown; name_value?: unknown }): string[] {
  return [row.common_name, row.name_value]
    .filter((value): value is string => typeof value === "string")
    .flatMap((value) => value.split(/[\n,]+/))
    .map((value) => normalizeHost(value))
    .filter((value): value is string => Boolean(value))
}

export function parseCrtshCertIds(payload: unknown, hostname: string, cap = CERT_ID_CAP): string[] {
  const host = normalizeHost(hostname)
  if (!host || !Array.isArray(payload)) return []
  const rows = payload
    .filter((row): row is Record<string, unknown> => Boolean(row) && typeof row === "object")
    .map((row) => ({
      names: rowNames(row),
      serial: typeof row.serial_number === "string" || typeof row.serial_number === "number"
        ? String(row.serial_number).trim().toLowerCase()
        : "",
      seen: typeof row.entry_timestamp === "string" ? row.entry_timestamp : "",
    }))
    .filter((row) => row.serial && row.names.includes(host))
    .sort((a, b) => (a.seen < b.seen ? 1 : a.seen > b.seen ? -1 : 0))
  const ids: string[] = []
  const seen = new Set<string>()
  for (const row of rows) {
    if (seen.has(row.serial)) continue
    seen.add(row.serial)
    ids.push(row.serial)
    if (ids.length >= cap) break
  }
  return ids
}

/** Sources write the same serial with or without leading zeros. */
export function sameCertId(id: string): string {
  return id.trim().toLowerCase().replace(/^0+(?=.)/, "")
}

export function newCertIds(current: string[], previous: string[]): string[] {
  const seen = new Set(previous.map(sameCertId))
  return current.filter((id) => !seen.has(sameCertId(id)))
}

function isoOf(value: unknown): string | null {
  if (typeof value !== "string" || !value) return null
  const time = Date.parse(/[zZ]|[+-]\d\d:?\d\d$/.test(value) ? value : `${value}Z`)
  return Number.isFinite(time) ? new Date(time).toISOString() : null
}

/** Earliest issuance per host. Only the newest hosts are kept: older ones can never count as new. */
export function hostDates(rows: Array<{ names: string[]; notBefore: unknown }>, apex: string): Record<string, string> {
  const first = new Map<string, string>()
  for (const row of rows) {
    const at = isoOf(row.notBefore)
    if (!at) continue
    for (const name of row.names) {
      if (name !== apex && !name.endsWith(`.${apex}`)) continue
      const known = first.get(name)
      if (!known || at < known) first.set(name, at)
    }
  }
  return Object.fromEntries([...first].sort((a, b) => (a[1] < b[1] ? 1 : -1)).slice(0, HOST_DATES_CAP))
}

export function certDates(rows: Array<{ id: string; notBefore: unknown }>, ids: string[]): Record<string, string> {
  const wanted = new Set(ids)
  const out: Record<string, string> = {}
  for (const row of rows) {
    const at = isoOf(row.notBefore)
    if (at && wanted.has(row.id)) out[row.id] = at
  }
  return out
}

function answerFromCrtsh(payload: unknown, apex: string, host: string | null): CtAnswer {
  const rows = (Array.isArray(payload) ? payload : []).filter(
    (row): row is Record<string, unknown> => Boolean(row) && typeof row === "object"
  )
  const certIds = host ? parseCrtshCertIds(payload, host) : []
  return {
    hosts: parseCrtshHosts(payload, apex, Number.MAX_SAFE_INTEGER),
    hostSince: hostDates(rows.map((row) => ({ names: rowNames(row), notBefore: row.not_before })), apex),
    certIds,
    certIssuedAt: certDates(
      rows.map((row) => ({ id: String(row.serial_number ?? "").trim().toLowerCase(), notBefore: row.not_before })),
      certIds
    ),
  }
}

const answers = new Map<string, { value: CtAnswer; expiresAt: number }>()
const inFlight = new Map<string, Promise<CtAnswer>>()
const waiting: Array<() => void> = []
let running = 0
let failures = 0
let pausedUntil = 0

export function resetCrtshState(): void {
  answers.clear()
  inFlight.clear()
  failures = 0
  pausedUntil = 0
}

/** The moment this scan stops waiting for CT. Set by the first question, shared by the others. */
export function ctDeadline(cache: Map<string, unknown>): number {
  const known = cache.get("ct.deadline")
  if (typeof known === "number") return known
  const deadline = Date.now() + CT_BUDGET_MS
  cache.set("ct.deadline", deadline)
  return deadline
}

async function takeSlot(): Promise<void> {
  if (running < CRTSH_PARALLEL) {
    running += 1
    return
  }
  await new Promise<void>((resolve) => waiting.push(resolve))
}

function freeSlot(): void {
  const next = waiting.shift()
  if (next) next()
  else running -= 1
}

/** The answer is shared between scans, so neither the deadline nor a stop ends the question, only the wait. */
export function untilDeadline<T>(work: Promise<T>, deadline: number, message: string): Promise<T> {
  const inTime = new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(message)), Math.max(0, deadline - Date.now()))
    work.then(resolve, reject).finally(() => clearTimeout(timer))
  })
  return untilStopped(inTime)
}

function crtshRetryableThrow(error: unknown): boolean {
  const name = error instanceof Error ? error.name : ""
  return name === "TimeoutError" || name === "AbortError" || name === "TypeError"
}

const RETRYABLE_CRTSH = new Set([404, 429, 500, 502, 503, 504])

async function readCrtshJson(query: string, deadline: number): Promise<unknown> {
  const url = `https://crt.sh/?q=${encodeURIComponent(query)}&output=json`
  let reason = "crtsh_timeout"
  for (let attempt = 0; attempt < CRTSH_ATTEMPTS; attempt += 1) {
    const pause = attempt === 0 ? 0 : 1500 * 2 ** (attempt - 1)
    if (deadline - Date.now() <= pause + 1000) break
    if (pause) await new Promise((resolve) => setTimeout(resolve, pause))
    try {
      const response = await fetch(url, {
        method: "GET",
        headers: { accept: "application/json", "user-agent": compilerUserAgent() },
        signal: AbortSignal.timeout(Math.min(CRTSH_TIMEOUT_MS, deadline - Date.now())),
      })
      if (response.ok) {
        const text = await response.text()
        try {
          return JSON.parse(text) as unknown
        } catch {
          reason = "crtsh_bad_json"
          continue
        }
      }
      await response.body?.cancel().catch(() => undefined)
      reason = `crtsh_http_${response.status}`
      if (!RETRYABLE_CRTSH.has(response.status)) break
    } catch (error) {
      if (!crtshRetryableThrow(error)) throw error
      reason = error instanceof Error && error.name === "TypeError" ? "crtsh_network" : "crtsh_timeout"
    }
  }
  throw new Error(reason)
}

/** One question, asked once per process while its answer is fresh or on its way. */
async function askCrtsh(query: string, deadline: number, read: (payload: unknown) => CtAnswer): Promise<{ value: CtAnswer; cached: boolean }> {
  const known = answers.get(query)
  if (known && known.expiresAt > Date.now()) return { value: known.value, cached: true }
  let work = inFlight.get(query)
  if (!work) {
    if (pausedUntil > Date.now()) throw new Error("crtsh_paused")
    work = (async () => {
      await takeSlot()
      try {
        if (Date.now() >= deadline) throw new Error("crtsh_timeout")
        const value = read(await readCrtshJson(query, deadline))
        failures = 0
        answers.delete(query)
        answers.set(query, { value, expiresAt: Date.now() + CRTSH_CACHE_TTL_MS })
        if (answers.size > CRTSH_CACHE_CAP) answers.delete(answers.keys().next().value as string)
        return value
      } catch (error) {
        failures += 1
        if (failures >= CRTSH_PAUSE_AFTER) {
          failures = 0
          pausedUntil = Date.now() + CRTSH_PAUSE_MS
        }
        throw error
      } finally {
        freeSlot()
      }
    })()
    inFlight.set(query, work)
    const clear = () => {
      if (inFlight.get(query) === work) inFlight.delete(query)
    }
    work.then(clear, clear)
  }
  return { value: await untilDeadline(work, deadline, "crtsh_timeout"), cached: false }
}

function askName(host: string, deadline: number) {
  const apex = extractApexDomain(host)
  return askCrtsh(host, deadline, (payload) => answerFromCrtsh(payload, apex, host))
}

export async function lookupCrtshHosts(cache: Map<string, unknown>, domain: string): Promise<CrtshLookup> {
  const apex = extractApexDomain(domain)
  const deadline = ctDeadline(cache)
  const wildcardQuery = `%.${apex}`
  const shape = (value: CtAnswer, query: string, wildcardFailed: boolean, cached: boolean): CrtshLookup => ({
    hosts: value.hosts.slice(0, CRTSH_CAP),
    hostsSeen: value.hosts.length,
    hostsSeenList: value.hosts,
    hostSince: value.hostSince,
    queried: apex,
    query,
    wildcardFailed,
    source: cached ? "cache" : "remote_api",
  })
  try {
    const answer = await askCrtsh(wildcardQuery, deadline, (payload) => answerFromCrtsh(payload, apex, null))
    return shape(answer.value, wildcardQuery, false, answer.cached)
  } catch (wildcardError) {
    try {
      const answer = await askName(apex, deadline)
      return shape(answer.value, apex, true, answer.cached)
    } catch {
      throw wildcardError
    }
  }
}

export async function lookupCrtshCerts(cache: Map<string, unknown>, hostname: string): Promise<CtAnswer | null> {
  const host = normalizeHost(hostname)
  if (!host) return null
  return (await askName(host, ctDeadline(cache))).value
}

export async function lookupCrtshCertIds(cache: Map<string, unknown>, hostname: string): Promise<string[]> {
  return (await lookupCrtshCerts(cache, hostname))?.certIds ?? []
}
