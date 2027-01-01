import { createHash, verify, X509Certificate } from "node:crypto"

import { compilerUserAgent } from "./compiler-ua"
import { timeLimit } from "./scan-scope"

/** RFC 6962: a public certificate carries signed receipts from the logs that recorded it. */
const SCT_LIST_OID = Buffer.from("060a2b06010401d679020402", "hex")
const LOG_LIST_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
const LOG_LIST_TTL_MS = 24 * 60 * 60 * 1000

export type CtLog = { name: string; operator: string; key: string }
export type CtReceipt = { logId: string; at: string; signed: Buffer; signature: Buffer }
export type CtProof = { log: string; operator: string; at: string }

type Tlv = { tag: number; raw: Buffer; body: Buffer; end: number }

function readTlv(bytes: Buffer, start: number): Tlv {
  let at = start + 1
  let length = bytes[at++]
  if (length & 0x80) {
    const count = length & 0x7f
    if (count === 0 || count > 4) throw new Error("der_length")
    length = 0
    for (let i = 0; i < count; i += 1) length = length * 256 + bytes[at++]
  }
  const end = at + length
  if (!Number.isFinite(end) || end > bytes.length) throw new Error("der_bounds")
  return { tag: bytes[start], raw: bytes.subarray(start, end), body: bytes.subarray(at, end), end }
}

function children(body: Buffer): Tlv[] {
  const out: Tlv[] = []
  for (let at = 0; at < body.length; ) {
    const next = readTlv(body, at)
    out.push(next)
    at = next.end
  }
  return out
}

function wrap(tag: number, body: Buffer): Buffer {
  const size: number[] = []
  if (body.length < 128) size.push(body.length)
  else {
    for (let left = body.length; left > 0; left = Math.floor(left / 256)) size.unshift(left % 256)
    size.unshift(0x80 | size.length)
  }
  return Buffer.concat([Buffer.from([tag, ...size]), body])
}

/** Receipts embedded in a certificate, each with the exact bytes its log signed. */
export function embeddedReceipts(certificate: Buffer, issuer: Buffer): CtReceipt[] {
  const parts = children(children(readTlv(certificate, 0).body)[0].body)
  const extensions = parts.find((part) => part.tag === 0xa3)
  if (!extensions) return []
  const all = children(readTlv(extensions.body, 0).body)
  const receipts = all.find((entry) => entry.body.indexOf(SCT_LIST_OID) === 0)
  if (!receipts) return []
  const kept = wrap(0xa3, wrap(0x30, Buffer.concat(all.filter((entry) => entry !== receipts).map((entry) => entry.raw))))
  const tbs = wrap(0x30, Buffer.concat(parts.map((part) => (part === extensions ? kept : part.raw))))
  const issuerKey = createHash("sha256")
    .update(new X509Certificate(issuer).publicKey.export({ type: "spki", format: "der" }))
    .digest()
  const tbsLength = Buffer.alloc(3)
  tbsLength.writeUIntBE(tbs.length, 0, 3)

  const octets = children(receipts.body)
  const list = readTlv(octets[octets.length - 1].body, 0).body
  const out: CtReceipt[] = []
  for (let at = 2; at + 2 <= list.length; ) {
    const size = list.readUInt16BE(at)
    const item = list.subarray(at + 2, at + 2 + size)
    at += 2 + size
    if (item[0] !== 0) continue
    const extensionSize = item.readUInt16BE(41)
    const signatureAt = 43 + extensionSize
    const signatureSize = item.readUInt16BE(signatureAt + 2)
    out.push({
      logId: item.subarray(1, 33).toString("base64"),
      at: new Date(Number(item.readBigUInt64BE(33))).toISOString(),
      signature: item.subarray(signatureAt + 4, signatureAt + 4 + signatureSize),
      signed: Buffer.concat([
        Buffer.from([0, 0]),
        item.subarray(33, 41),
        Buffer.from([0, 1]),
        issuerKey,
        tbsLength,
        tbs,
        item.subarray(41, signatureAt),
      ]),
    })
  }
  return out
}

export function provenReceipts(receipts: CtReceipt[], logs: ReadonlyMap<string, CtLog>): CtProof[] {
  const out: CtProof[] = []
  for (const receipt of receipts) {
    const log = logs.get(receipt.logId)
    if (!log) continue
    const key = { key: Buffer.from(log.key, "base64"), format: "der", type: "spki" } as const
    if (verify("sha256", receipt.signed, key, receipt.signature)) out.push({ log: log.name, operator: log.operator, at: receipt.at })
  }
  return out
}

export function parseLogList(payload: unknown): Map<string, CtLog> {
  const logs = new Map<string, CtLog>()
  const operators = (payload as { operators?: unknown })?.operators
  for (const operator of Array.isArray(operators) ? operators : []) {
    for (const log of [...(operator.logs ?? []), ...(operator.tiled_logs ?? [])]) {
      if (typeof log?.log_id !== "string" || typeof log?.key !== "string") continue
      logs.set(log.log_id, { name: String(log.description ?? ""), operator: String(operator.name ?? ""), key: log.key })
    }
  }
  return logs
}

let known: { logs: Map<string, CtLog>; expiresAt: number } | null = null

/** The public list of logs. An older copy still verifies when a refresh fails. */
export async function readLogList(): Promise<Map<string, CtLog>> {
  if (known && known.expiresAt > Date.now()) return known.logs
  try {
    const response = await fetch(LOG_LIST_URL, {
      headers: { accept: "application/json", "user-agent": compilerUserAgent() },
      signal: timeLimit(8_000),
    })
    if (!response.ok) throw new Error(`log_list_http_${response.status}`)
    const logs = parseLogList(await response.json())
    if (logs.size === 0) throw new Error("log_list_empty")
    known = { logs, expiresAt: Date.now() + LOG_LIST_TTL_MS }
    return logs
  } catch (error) {
    if (known) return known.logs
    throw error
  }
}
