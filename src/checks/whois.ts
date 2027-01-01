import type { ScanCheckResult, ScanRuntimeContext } from "../types"
import { createCheckList } from "./progress"
import { normalizeDomain } from "./utils"
import { fetchRdapDomain } from "../rdap"
import { extractApexDomain } from "../validation"

type RdapResponse = {
  status?: string[]
  entities?: Array<{ roles?: string[]; vcardArray?: unknown[] }>
  events?: Array<{ eventAction?: string; eventDate?: string }>
}

function extractRegistrar(data: RdapResponse): string | null {
  const registrarEntity = data.entities?.find((entity) =>
    entity.roles?.some((role) => role.toLowerCase() === "registrar")
  )
  const rawCard = registrarEntity?.vcardArray?.[1]
  if (!Array.isArray(rawCard)) return null
  const fnRow = rawCard.find((entry) => Array.isArray(entry) && entry[0] === "fn")
  if (!Array.isArray(fnRow)) return null
  return typeof fnRow[3] === "string" ? fnRow[3] : null
}

function extractExpiry(data: RdapResponse): string | null {
  const expirationEvent = data.events?.find((event) =>
    event.eventAction?.toLowerCase().includes("expiration")
  )
  return expirationEvent?.eventDate ?? null
}

export function extractRdapCreated(data: RdapResponse): string | null {
  const created = data.events?.find((event) => {
    const action = event.eventAction?.toLowerCase() ?? ""
    return action === "registration" || action === "registered"
  })
  return created?.eventDate ?? null
}

export function extractRdapTransferLock(data: RdapResponse): "locked" | "unlocked" | "unknown" {
  if (!Array.isArray(data.status) || data.status.length === 0) return "unknown"
  const locked = data.status.some((status) => status.toLowerCase().includes("transfer prohibited"))
  return locked ? "locked" : "unlocked"
}

export async function runWhoisChecks(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Promise<ScanCheckResult[]> {
  const domain = normalizeDomain(ctx.domain)
  const lookupDomain = extractApexDomain(domain)
  const usedApexFallback = lookupDomain !== domain
  const results = createCheckList(ctx)
  let registrar: string | null = null
  let expiryDate: string | null = null
  let createdDate: string | null = null
  let transferLock: "locked" | "unlocked" | "unknown" = "unknown"
  let rdapStatus: number | null = null

  try {
    void base.whois_registrar
    const response = await fetchRdapDomain(lookupDomain)
    rdapStatus = response.status
    if (response.data) {
      const data = response.data
      registrar = extractRegistrar(data)
      expiryDate = extractExpiry(data)
      createdDate = extractRdapCreated(data)
      transferLock = extractRdapTransferLock(data)
    }
  } catch {
    // Keep nulls and mark checks accordingly.
  }

  {
    const item = { ...base.whois_registrar }
    item.status = "done"
    item.issueCount = registrar ? 0 : 0
    item.severity = "ok"
    item.summary = registrar ?? ""
    item.details = {
      reason: registrar ? "rdap_registrar" : "rdap_registrar_unread",
      signalType: "informational",
      registrar: registrar ?? null,
      queriedDomain: lookupDomain,
      fallbackFromSubdomain: usedApexFallback,
      rdapStatus,
    }
    results.push(item)
    ctx.cache.set("whois.registrar", registrar)
  }

  {
    const item = { ...base.whois_expiry }
    if (!expiryDate) {
      item.status = "done"
      item.issueCount = 0
      item.severity = "ok"
      item.summary = rdapStatus ? `Not read, RDAP ${rdapStatus}` : "Not read"
      item.details = {
        queriedDomain: lookupDomain,
        fallbackFromSubdomain: usedApexFallback,
        reason: "domain_expiry_unread",
        signalType: "informational",
        rdapStatus,
      }
    } else {
      const expiresAt = new Date(expiryDate)
      const remainingDays = Math.floor((expiresAt.getTime() - Date.now()) / 86400000)
      item.status = "done"
      item.issueCount = remainingDays < 30 ? 1 : 0
      item.severity = remainingDays < 30 ? "warning" : "ok"
      item.summary = `Domain expires in ${remainingDays} days`
      item.details = { expiryDate, remainingDays, queriedDomain: lookupDomain }
      ctx.cache.set("whois.remainingDays", remainingDays)
    }
    results.push(item)
  }

  {
    const item = { ...base.whois_rdap_created }
    item.status = "done"
    item.issueCount = 0
    item.severity = "ok"
    item.summary = createdDate ?? "Creation date unavailable"
    item.details = {
      reason: createdDate ? "rdap_created" : "rdap_created_unavailable",
      signalType: "informational",
      createdDate,
      queriedDomain: lookupDomain,
      rdapStatus,
    }
    results.push(item)
  }

  {
    const item = { ...base.whois_rdap_lock }
    const unlocked = transferLock === "unlocked"
    item.status = "done"
    item.issueCount = unlocked ? 1 : 0
    item.severity = unlocked ? "warning" : "ok"
    item.summary =
      transferLock === "locked"
        ? "Transfer lock present"
        : transferLock === "unlocked"
          ? "Transfer lock absent"
          : "Transfer lock unavailable"
    item.details = {
      reason:
        transferLock === "locked"
          ? "rdap_transfer_locked"
          : transferLock === "unlocked"
            ? "rdap_transfer_unlocked"
            : "rdap_lock_unavailable",
      signalType: "informational",
      transferLock,
      queriedDomain: lookupDomain,
      rdapStatus,
    }
    results.push(item)
  }

  return results
}
