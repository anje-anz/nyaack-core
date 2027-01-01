import { newCertIds } from "../crtsh"
import { certBaseline, freshCerts, servedIsNew, type CtBaseline, type ServedCert } from "../ct-history"
import type { IssueSeverity } from "../types"

export type CtWatchReason =
  | "ct_cert_new"
  | "ct_cert_unchanged"
  | "ct_cert_baseline"
  | "ct_cert_none"
  | "ct_cert_unavailable"

export type CtWatchOutcome = {
  reason: CtWatchReason
  severity: IssueSeverity
  issueCount: number
  signalType: "informational"
  summary: string
  certIds: string[]
  newCertIds: string[]
}

export function assessCtCertWatch(input: {
  current: string[] | null
  previous: string[] | null
  /** New ids already worked out by the caller, when plain comparison is not enough. */
  fresh?: string[]
}): CtWatchOutcome {
  if (!input.current) {
    return {
      reason: "ct_cert_unavailable",
      severity: "ok",
      issueCount: 0,
      signalType: "informational",
      summary: "Certificate Transparency is unavailable for this name.",
      certIds: [],
      newCertIds: [],
    }
  }
  const previous = input.previous ?? []
  if (previous.length === 0) {
    if (input.current.length === 0) {
      return {
        reason: "ct_cert_none",
        severity: "ok",
        issueCount: 0,
        signalType: "informational",
        summary: "No CT certificate for this name.",
        certIds: [],
        newCertIds: [],
      }
    }
    return {
      reason: "ct_cert_baseline",
      severity: "ok",
      issueCount: 0,
      signalType: "informational",
      summary: "First CT sample for this name.",
      certIds: input.current,
      newCertIds: [],
    }
  }
  const appeared = input.fresh ?? newCertIds(input.current, previous)
  if (appeared.length > 0) {
    return {
      reason: "ct_cert_new",
      severity: "ok",
      issueCount: 0,
      signalType: "informational",
      summary: "A new certificate appeared for this name.",
      certIds: input.current,
      newCertIds: appeared.slice(0, 5),
    }
  }
  return {
    reason: "ct_cert_unchanged",
    severity: "ok",
    issueCount: 0,
    signalType: "informational",
    summary: "No new certificate for this name.",
    certIds: input.current,
    newCertIds: [],
  }
}

type CertFacts = {
  certIds: string[] | null
  certIssuedAt: Record<string, string>
  certSeenAt?: Record<string, string>
  provider: string | null
  fullReadAt?: string | null
  readAt: string | null
  served: ServedCert | null
}

/** Facts a stored row keeps, so another account's history can be compared again later. */
export function certFacts(details: Record<string, unknown> | undefined): CertFacts {
  const unavailable = details?.reason === "ct_cert_unavailable" || details?.sourcesDown === true
  return {
    certIds: unavailable ? null : Array.isArray(details?.certIds) ? (details.certIds as string[]) : [],
    certIssuedAt: (details?.certIssuedAt as Record<string, string> | undefined) ?? {},
    provider: typeof details?.provider === "string" ? details.provider : "crtsh",
    ...(details?.certSeenAt ? { certSeenAt: details.certSeenAt as Record<string, string> } : {}),
    ...(typeof details?.fullReadAt === "string" ? { fullReadAt: details.fullReadAt } : {}),
    readAt: typeof details?.readAt === "string" ? details.readAt : null,
    served: (details?.served as ServedCert | undefined) ?? null,
  }
}

export function compareCertWatch(
  facts: CertFacts,
  previousDetails: Record<string, unknown> | null | undefined
): { outcome: CtWatchOutcome; details: Record<string, unknown> } {
  const previous = certBaseline(previousDetails)
  const served = facts.served ? { served: facts.served } : {}
  if (facts.certIds === null) {
    const isNew = facts.served !== null && servedIsNew(facts.served, previous)
    const outcome = isNew
      ? assessCtCertWatch({ current: [facts.served!.id], previous: previous!.values, fresh: [facts.served!.id] })
      : assessCtCertWatch({ current: null, previous: null })
    const baseline: CtBaseline | null =
      isNew && previous ? { ...previous, values: [...previous.values, facts.served!.id] } : previous
    return {
      outcome: { ...outcome, certIds: [] },
      details: {
        certIds: [],
        sourcesDown: true,
        ...(isNew ? { provider: "served" } : {}),
        ...served,
        ...(baseline ? { baseline } : {}),
        ...(isNew ? { newCertIds: [facts.served!.id] } : {}),
      },
    }
  }
  const outcome = assessCtCertWatch({
    current: facts.certIds,
    previous: previous?.values ?? [],
    fresh: previous
      ? freshCerts({ ids: facts.certIds, provider: facts.provider ?? "crtsh", issuedAt: { ...facts.certIssuedAt, ...facts.certSeenAt } }, previous)
      : undefined,
  })
  return {
    outcome,
    details: {
      certIds: outcome.certIds,
      certIssuedAt: facts.certIssuedAt,
      ...(facts.certSeenAt ? { certSeenAt: facts.certSeenAt } : {}),
      provider: facts.provider,
      ...(facts.fullReadAt ? { fullReadAt: facts.fullReadAt } : {}),
      ...(facts.readAt ? { readAt: facts.readAt } : {}),
      ...served,
      ...(outcome.newCertIds.length ? { newCertIds: outcome.newCertIds } : {}),
    },
  }
}
