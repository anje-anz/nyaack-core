import type { ScanCheckDetails, ScanCheckResult } from "./types"

const HIDDEN_KEYS = new Set([
  "html",
  "sample",
  "body",
  "credentials",
  "summary",
  "secret",
  "password",
  "token",
  // Kept for the next comparison, not for the reader.
  "baseline",
  "hostSince",
  "certIssuedAt",
  "certSeenAt",
  "recentOnly",
  "sourcesDown",
])

export function isHiddenDetailKey(key: string): boolean {
  return HIDDEN_KEYS.has(key)
}

const EXPORT_OMIT_KEYS = new Set([
  ...HIDDEN_KEYS,
  "findings",
  "evidence",
])

const LINE_CAP = 32
const LIST_CAP = 20
const DEPTH_CAP = 5

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value)
}

function scalarText(value: unknown): string | null {
  if (typeof value === "string") {
    const text = value.trim()
    return text ? text : null
  }
  if (typeof value === "number" && Number.isFinite(value)) return String(value)
  if (typeof value === "boolean") return value ? "true" : "false"
  return null
}

function listText(values: unknown[]): string | null {
  const parts = values
    .map((value) => scalarText(value))
    .filter((value): value is string => Boolean(value))
  if (parts.length === 0) return null
  const shown = parts.slice(0, LIST_CAP)
  const extra = parts.length - shown.length
  return extra > 0 ? `${shown.join(", ")} (+${extra})` : shown.join(", ")
}

function objectText(value: Record<string, unknown>, depth: number): string | null {
  const parts: string[] = []
  for (const [key, entry] of Object.entries(value)) {
    if (HIDDEN_KEYS.has(key)) continue
    const text = valueText(entry, depth + 1)
    if (text) parts.push(`${key} ${text}`)
  }
  return parts.length > 0 ? parts.join(" · ") : null
}

function valueText(value: unknown, depth = 0): string | null {
  if (depth > DEPTH_CAP) return null
  const scalar = scalarText(value)
  if (scalar) return scalar
  if (Array.isArray(value)) {
    if (value.every((entry) => scalarText(entry))) return listText(value)
    const rows = value
      .map((entry) => (isRecord(entry) ? objectText(entry, depth + 1) : valueText(entry, depth + 1)))
      .filter((entry): entry is string => Boolean(entry))
      .slice(0, LIST_CAP)
    return rows.length > 0 ? rows.join("; ") : null
  }
  if (isRecord(value)) return objectText(value, depth)
  return null
}

function pushLine(lines: string[], line: string | null) {
  if (!line || lines.includes(line) || lines.length >= LINE_CAP) return
  lines.push(line)
}

/** Lines shown when a check row is opened. Closed rows keep the summary. */
export function checkDetailLines(check: ScanCheckResult): string[] {
  const details = check.details ?? {}
  const lines: string[] = []
  pushLine(lines, typeof details.reason === "string" ? details.reason : null)
  pushLine(lines, typeof details.signalType === "string" ? `signal ${details.signalType}` : null)
  pushLine(lines, typeof details.confidence === "string" ? `confidence ${details.confidence}` : null)
  pushLine(lines, typeof details.error === "string" ? details.error : null)
  pushLine(lines, check.id)

  for (const [key, value] of Object.entries(details)) {
    if (key === "reason" || key === "signalType" || key === "confidence" || key === "error") continue
    if (key === "evidence" || key === "provenance" || key === "findings") continue
    if (HIDDEN_KEYS.has(key)) continue
    const text = valueText(value)
    if (text) pushLine(lines, `${key}: ${text}`)
  }

  if (Array.isArray(details.findings)) {
    for (const finding of details.findings.slice(0, LIST_CAP)) {
      if (!isRecord(finding)) continue
      const text = objectText(finding, 0)
      if (text) pushLine(lines, text)
    }
  }

  for (const item of details.evidence ?? []) {
    if (!isRecord(item)) continue
    const text = objectText(item, 0)
    if (text) pushLine(lines, text)
  }

  for (const item of details.provenance ?? []) {
    const text = [item.provider, item.source, item.checkedAt].filter(Boolean).join(" · ")
    if (text) pushLine(lines, text)
  }

  return lines
}

function publicValue(value: unknown, depth = 0): unknown {
  if (depth > DEPTH_CAP) return undefined
  const scalar = scalarText(value)
  if (scalar !== null || value === null) return value === null ? null : value
  if (typeof value === "boolean" || typeof value === "number") return value
  if (Array.isArray(value)) {
    const items = value
      .map((entry) => publicValue(entry, depth + 1))
      .filter((entry) => entry !== undefined)
      .slice(0, 50)
    return items.length > 0 ? items : undefined
  }
  if (!isRecord(value)) return undefined
  const out: Record<string, unknown> = {}
  for (const [key, entry] of Object.entries(value)) {
    if (HIDDEN_KEYS.has(key)) continue
    const next = publicValue(entry, depth + 1)
    if (next !== undefined) out[key] = next
  }
  return Object.keys(out).length > 0 ? out : undefined
}

/** Redacted details for JSON and Markdown export. Secrets and bodies stay out. */
export function publicCheckDetails(details: ScanCheckDetails | undefined): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  if (!details) return out
  for (const [key, value] of Object.entries(details)) {
    if (EXPORT_OMIT_KEYS.has(key)) continue
    const next = publicValue(value)
    if (next !== undefined) out[key] = next
  }
  return out
}

/** Flattened public facts for Markdown export. */
export function publicDetailFactLines(details: ScanCheckDetails | undefined): string[] {
  const lines: string[] = []
  const publicDetails = publicCheckDetails(details)
  for (const [key, value] of Object.entries(publicDetails)) {
    if (key === "reason" || key === "signalType") continue
    const text = valueText(value)
    if (text) lines.push(`${key}: ${text}`)
  }
  return lines
}
