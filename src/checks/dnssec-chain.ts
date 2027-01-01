import { Question, SecurityStatus, dnssecLookUp, type Resolver } from "@relaycorp/dnssec"

import { compilerUserAgent } from "../compiler-ua"
import { timeLimit } from "../scan-scope"
import type { IssueSeverity, ScanCheckResult } from "../types"

const DOH_URL = "https://cloudflare-dns.com/dns-query"
const QUERY_TIMEOUT_MS = 8000
const CHAIN_BUDGET_MS = 15000
const DNS_CLASS_IN = 1
const OPT_TYPE = 41
const OPT_PAYLOAD = 4096
const DO_FLAG = 0x8000
const RD_CD_FLAGS = 0x0110

export type DnssecChainReason =
  | "dnssec_chain_secure"
  | "dnssec_insecure"
  | "dnssec_bogus"
  | "dnssec_indeterminate"

export type DnssecChainOutcome = {
  reason: DnssecChainReason
  severity: IssueSeverity
  issueCount: number
  signalType: "suspicious_signal" | "informational"
  summary: string
}

const OUTCOMES: Record<SecurityStatus, DnssecChainOutcome> = {
  [SecurityStatus.SECURE]: {
    reason: "dnssec_chain_secure",
    severity: "ok",
    issueCount: 0,
    signalType: "informational",
    summary: "The DNSSEC chain validates up to the root.",
  },
  [SecurityStatus.INSECURE]: {
    reason: "dnssec_insecure",
    severity: "ok",
    issueCount: 0,
    signalType: "informational",
    summary: "The zone is not signed.",
  },
  [SecurityStatus.BOGUS]: {
    reason: "dnssec_bogus",
    severity: "warning",
    issueCount: 1,
    signalType: "suspicious_signal",
    summary: "The DNSSEC chain does not validate.",
  },
  [SecurityStatus.INDETERMINATE]: {
    reason: "dnssec_indeterminate",
    severity: "ok",
    issueCount: 0,
    signalType: "informational",
    summary: "The DNSSEC chain could not be completed.",
  },
}

export function dnssecChainOutcome(status: SecurityStatus | string): DnssecChainOutcome {
  if (status in OUTCOMES) return OUTCOMES[status as SecurityStatus]
  return OUTCOMES[SecurityStatus.INDETERMINATE]
}

function encodeDnsName(name: string): Buffer {
  const trimmed = name.endsWith(".") ? name.slice(0, -1) : name
  if (!trimmed) return Buffer.from([0])
  const chunks: Buffer[] = []
  for (const label of trimmed.split(".")) {
    const bytes = Buffer.from(label, "utf8")
    if (bytes.length < 1 || bytes.length > 63) throw new Error("dns_label")
    chunks.push(Buffer.from([bytes.length]), bytes)
  }
  chunks.push(Buffer.from([0]))
  return Buffer.concat(chunks)
}

export function encodeDnssecQuery(name: string, typeId: number): Buffer {
  if (!Number.isInteger(typeId) || typeId < 1 || typeId > 65535) throw new Error("dns_type")
  const qname = encodeDnsName(name)
  const header = Buffer.alloc(12)
  header.writeUInt16BE(0, 0)
  header.writeUInt16BE(RD_CD_FLAGS, 2)
  header.writeUInt16BE(1, 4)
  header.writeUInt16BE(1, 10)
  const question = Buffer.alloc(qname.length + 4)
  qname.copy(question, 0)
  question.writeUInt16BE(typeId, qname.length)
  question.writeUInt16BE(DNS_CLASS_IN, qname.length + 2)
  const opt = Buffer.alloc(11)
  opt.writeUInt8(0, 0)
  opt.writeUInt16BE(OPT_TYPE, 1)
  opt.writeUInt16BE(OPT_PAYLOAD, 3)
  opt.writeUInt16BE(DO_FLAG, 7)
  return Buffer.concat([header, question, opt])
}

export async function cloudflareDnssecResolver(question: Question): Promise<Buffer> {
  const query = encodeDnssecQuery(question.name, question.typeId)
  const response = await fetch(DOH_URL, {
    method: "POST",
    headers: {
      accept: "application/dns-message",
      "content-type": "application/dns-message",
      "user-agent": compilerUserAgent(),
    },
    body: new Uint8Array(query),
    signal: timeLimit(QUERY_TIMEOUT_MS),
  })
  if (!response.ok) throw new Error(`doh_http_${response.status}`)
  const bytes = Buffer.from(await response.arrayBuffer())
  if (bytes.length < 12) throw new Error("doh_short")
  return bytes
}

async function withBudget<T>(work: Promise<T>): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error("dnssec_timeout")), CHAIN_BUDGET_MS)
  })
  try {
    return await Promise.race([work, timeout])
  } finally {
    if (timer) clearTimeout(timer)
  }
}

export async function readDnssecChain(apex: string, resolver: Resolver = cloudflareDnssecResolver) {
  const host = apex.trim().toLowerCase().replace(/\.$/, "")
  if (!host) throw new Error("dnssec_apex")
  return withBudget(dnssecLookUp(new Question(host, "SOA"), resolver))
}

function chainCheck(
  item: ScanCheckResult,
  queriedDomain: string,
  outcome: DnssecChainOutcome,
  extra?: ScanCheckResult["details"]
): ScanCheckResult {
  return {
    ...item,
    status: "done",
    issueCount: outcome.issueCount,
    severity: outcome.severity,
    summary: outcome.summary,
    details: {
      reason: outcome.reason,
      signalType: outcome.signalType,
      queriedDomain,
      ...extra,
    },
  }
}

export async function fillDnssecChainCheck(
  item: ScanCheckResult,
  apex: string,
  resolver?: Resolver,
  dsPresent?: boolean | null
): Promise<ScanCheckResult> {
  const queriedDomain = apex.trim().toLowerCase().replace(/\.$/, "")
  if (dsPresent === false) {
    return chainCheck(item, queriedDomain, dnssecChainOutcome(SecurityStatus.INSECURE))
  }
  try {
    const chain = await readDnssecChain(apex, resolver)
    const outcome = dnssecChainOutcome(chain.status)
    const reasonChain = chain.status === SecurityStatus.SECURE ? [] : chain.reasonChain.slice(0, 4)
    return chainCheck(item, queriedDomain, outcome, {
      dnssecStatus: chain.status,
      ...(reasonChain.length ? { reasonChain } : {}),
    })
  } catch (error) {
    const outcome = dnssecChainOutcome(SecurityStatus.INDETERMINATE)
    return chainCheck(item, queriedDomain, outcome, {
      error: error instanceof Error ? error.message : "Unknown error",
    })
  }
}
