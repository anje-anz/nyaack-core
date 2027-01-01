import { compilerUserAgent } from "./compiler-ua"
import { services } from "./services"
import { certDates, hostDates, normalizeHost, untilDeadline, type CtAnswer } from "./crtsh"

const CACHE_TTL_MS = 30 * 60 * 1000
const CACHE_CAP = 100
const TIMEOUT_MS = 20_000
const ATTEMPTS = 3
const CERT_CAP = 20
/** Without a key the public allowance is small, so a scan takes fewer pages. */
const PAGES_WITHOUT_KEY = 3
const PAGES_WITH_KEY = 10

type Row = { id: string; names: string[]; serial: string; notBefore: unknown }

const answers = new Map<string, { value: Row[]; expiresAt: number }>()
const inFlight = new Map<string, Promise<Row[]>>()
let pausedUntil = 0

export function resetCertSpotterState(): void {
  answers.clear()
  inFlight.clear()
  pausedUntil = 0
}

function rowsOf(payload: unknown): Row[] {
  if (!Array.isArray(payload)) throw new Error("certspotter_bad_json")
  return payload
    .filter((row): row is Record<string, unknown> => Boolean(row) && typeof row === "object")
    .map((row) => ({
      id: String(row.id ?? ""),
      names: (Array.isArray(row.dns_names) ? row.dns_names : [])
        .map((name) => normalizeHost(String(name)))
        .filter((name): name is string => Boolean(name)),
      serial: typeof row.serial_number === "string" ? row.serial_number.toLowerCase() : "",
      notBefore: row.not_before,
    }))
}

async function readPage(apex: string, after: string, key: string, deadline: number): Promise<Row[]> {
  const query = new URLSearchParams({ domain: apex, include_subdomains: "true" })
  query.append("expand", "dns_names")
  query.append("expand", "serial_number")
  if (after) query.set("after", after)
  let reason = "certspotter_timeout"
  for (let attempt = 0; attempt < ATTEMPTS; attempt += 1) {
    const wait = Math.max(0, pausedUntil - Date.now())
    if (deadline - Date.now() <= wait + 1000) break
    if (wait) await new Promise((resolve) => setTimeout(resolve, wait))
    try {
      const response = await fetch(`https://api.certspotter.com/v1/issuances?${query}`, {
        headers: {
          accept: "application/json",
          "user-agent": compilerUserAgent(),
          ...(key ? { authorization: `Bearer ${key}` } : {}),
        },
        signal: AbortSignal.timeout(Math.min(TIMEOUT_MS, deadline - Date.now())),
      })
      if (response.ok) return rowsOf(await response.json())
      await response.body?.cancel().catch(() => undefined)
      reason = `certspotter_http_${response.status}`
      if (response.status !== 429 && response.status < 500) break
      const seconds = Number(response.headers.get("retry-after"))
      pausedUntil = Date.now() + (Number.isFinite(seconds) && seconds > 0 ? seconds : 5) * 1000
    } catch (error) {
      const name = error instanceof Error ? error.name : ""
      if (name !== "TimeoutError" && name !== "AbortError" && name !== "TypeError") throw error
      reason = name === "TypeError" ? "certspotter_network" : "certspotter_timeout"
    }
  }
  throw new Error(reason)
}

async function readAll(apex: string, deadline: number): Promise<Row[]> {
  const key = services().certSpotterKey?.trim() ?? ""
  const pages = key ? PAGES_WITH_KEY : PAGES_WITHOUT_KEY
  const rows: Row[] = []
  let after = ""
  for (let page = 0; page < pages; page += 1) {
    const next = await readPage(apex, after, key, deadline)
    if (next.length === 0) return rows
    rows.push(...next)
    after = next[next.length - 1].id
    if (!after) return rows
  }
  // Pages come oldest first: a cut list would hide the newest certificates.
  throw new Error("certspotter_truncated")
}

/** Unexpired certificates for the apex and everything under it, asked once per process while fresh. */
export async function lookupCertSpotter(apex: string, hostname: string, deadline: number): Promise<{ value: CtAnswer; cached: boolean }> {
  const known = answers.get(apex)
  const cached = Boolean(known && known.expiresAt > Date.now())
  let rows = cached && known ? known.value : null
  if (!rows) {
    let work = inFlight.get(apex)
    if (!work) {
      work = readAll(apex, deadline).then((value) => {
        answers.delete(apex)
        answers.set(apex, { value, expiresAt: Date.now() + CACHE_TTL_MS })
        if (answers.size > CACHE_CAP) answers.delete(answers.keys().next().value as string)
        return value
      })
      inFlight.set(apex, work)
      const clear = () => {
        if (inFlight.get(apex) === work) inFlight.delete(apex)
      }
      work.then(clear, clear)
    }
    rows = await untilDeadline(work, deadline, "certspotter_timeout")
  }
  const hosts = new Set<string>()
  for (const row of rows) for (const name of row.names) if (name === apex || name.endsWith(`.${apex}`)) hosts.add(name)
  const named = rows
    .filter((row) => row.serial && row.names.includes(hostname))
    .sort((a, b) => (String(a.notBefore) < String(b.notBefore) ? 1 : -1))
  const certIds = [...new Set(named.map((row) => row.serial))].slice(0, CERT_CAP)
  return {
    cached,
    value: {
      hosts: [...hosts],
      hostSince: hostDates(rows, apex),
      certIds,
      certIssuedAt: certDates(named.map((row) => ({ id: row.serial, notBefore: row.notBefore })), certIds),
    },
  }
}
