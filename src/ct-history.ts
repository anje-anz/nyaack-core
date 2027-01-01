import { newCertIds, newHostsVsPrevious, sameCertId } from "./crtsh"

/** What the last good read left behind. A failed read carries it forward, so one bad day does not erase it. */
export type CtBaseline = { values: string[]; provider: string; readAt: string | null }

/** The two CT rows of the caller's last scan, as they were stored. */
export type PreviousCt = {
  subdomains?: Record<string, unknown> | null
  watch?: Record<string, unknown> | null
}

export type ServedCert = { id: string; issuedAt: string | null }

export const CT_INDEX_PROVIDER = "nyaack_index"

const DAY_MS = 24 * 60 * 60 * 1000
const NEW_HOST_CAP = 50

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : []
}

function carried(details: Record<string, unknown> | null | undefined): CtBaseline | null {
  const value = details?.baseline as Partial<CtBaseline> | undefined
  const values = strings(value?.values)
  if (!value || values.length === 0) return null
  return {
    values,
    provider: typeof value.provider === "string" ? value.provider : "crtsh",
    readAt: typeof value.readAt === "string" ? value.readAt : null,
  }
}

function own(details: Record<string, unknown> | null | undefined, values: string[]): CtBaseline | null {
  if (values.length === 0) return null
  return {
    values,
    // Rows stored before the second source existed all came from crt.sh.
    provider: typeof details?.provider === "string" ? details.provider : "crtsh",
    readAt: typeof details?.readAt === "string" ? details.readAt : null,
  }
}

export function certBaseline(details: Record<string, unknown> | null | undefined): CtBaseline | null {
  return own(details, strings(details?.certIds)) ?? carried(details)
}

/** Names from the apex query alone, or only from the time our index covers. */
export function isPartialHosts(details: Record<string, unknown> | null | undefined): boolean {
  return details?.wildcardFailed === true || details?.reason === "ct_hosts_apex_only" || details?.recentOnly === true
}

/** A partial list does not replace the last full one. */
export function hostBaseline(details: Record<string, unknown> | null | undefined): CtBaseline | null {
  const full = strings(details?.hostsSeenList)
  const hosts = full.length > 0 ? full : strings(details?.hosts)
  return isPartialHosts(details) ? (carried(details) ?? own(details, hosts)) : (own(details, hosts) ?? carried(details))
}

/**
 * Two sources do not hold the same archive. When the source changed, a value counts as new only if it was
 * issued after the last read, so an old certificate seen for the first time does not raise an alert.
 */
function issuedSince(values: string[], dates: Record<string, string>, readAt: string | null): string[] {
  if (!readAt) return []
  const from = Date.parse(readAt) - DAY_MS
  return values.filter((value) => dates[value] && Date.parse(dates[value]) >= from)
}

export function freshCerts(
  current: { ids: string[]; provider: string; issuedAt: Record<string, string> },
  previous: CtBaseline
): string[] {
  const fresh = newCertIds(current.ids, previous.values)
  const same = current.provider === previous.provider && current.provider !== CT_INDEX_PROVIDER
  return same ? fresh : issuedSince(fresh, current.issuedAt, previous.readAt)
}

export function freshHosts(
  current: { hosts: string[]; provider: string; since: Record<string, string> },
  previous: CtBaseline | null
): string[] {
  if (!previous) return []
  const fresh = newHostsVsPrevious(current.hosts, previous.values)
  // The index keeps expired hosts another account's last list may not have, so there only dates can say "new".
  const same = current.provider === previous.provider && current.provider !== CT_INDEX_PROVIDER
  return (same ? fresh : issuedSince(fresh, current.since, previous.readAt)).slice(0, NEW_HOST_CAP)
}

/** With both sources down, the certificate the host serves can still show that a new one exists. */
export function servedIsNew(served: ServedCert | null, previous: CtBaseline | null): boolean {
  if (!served?.issuedAt || !previous?.readAt) return false
  if (previous.values.some((id) => sameCertId(id) === sameCertId(served.id))) return false
  return Date.parse(served.issuedAt) >= Date.parse(previous.readAt) - DAY_MS
}
