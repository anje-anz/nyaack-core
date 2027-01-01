const HEAD_LIMIT = 96_000
const META_RE = /<meta\b[^>]*>/gi

const OG_KEYS = new Set(["og:image", "og:image:url", "og:image:secure_url"])
const TWITTER_KEYS = new Set(["twitter:image", "twitter:image:src"])

function attr(tag: string, name: string): string | null {
  const match = tag.match(new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i"))
  if (!match) return null
  const value = (match[1] ?? match[2] ?? match[3] ?? "").trim()
  return value.length > 0 ? value : null
}

function decodeAttr(value: string): string {
  return value
    .replace(/&amp;/gi, "&")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
}

export function safeShareImageUrl(value: unknown, baseUrl?: string | null): string | null {
  if (typeof value !== "string") return null
  const raw = decodeAttr(value.trim())
  if (!raw) return null
  try {
    const url = baseUrl ? new URL(raw, baseUrl) : new URL(raw)
    if (url.protocol !== "http:" && url.protocol !== "https:") return null
    if (url.username || url.password) return null
    return url.href
  } catch {
    return null
  }
}

function metaKind(tag: string): "og" | "twitter" | null {
  const key = (attr(tag, "property") ?? attr(tag, "name") ?? "").toLowerCase()
  if (OG_KEYS.has(key)) return "og"
  if (TWITTER_KEYS.has(key)) return "twitter"
  return null
}

export function extractShareImageUrl(html: string, baseUrl: string): string | null {
  if (!html || !baseUrl) return null
  const headEnd = html.search(/<\/head>/i)
  const slice = html.slice(0, headEnd >= 0 ? headEnd : Math.min(html.length, HEAD_LIMIT))
  let og: string | null = null
  let twitter: string | null = null
  for (const match of slice.matchAll(META_RE)) {
    const tag = match[0]
    const kind = metaKind(tag)
    if (!kind) continue
    const content = attr(tag, "content")
    if (!content) continue
    const resolved = safeShareImageUrl(content, baseUrl)
    if (!resolved) continue
    if (kind === "og" && !og) og = resolved
    if (kind === "twitter" && !twitter) twitter = resolved
  }
  return og ?? twitter
}

export function shareImageUrlFromChecks(
  checks: Array<{ id: string; details?: Record<string, unknown> | null }> | null | undefined,
): string | null {
  const details = checks?.find((check) => check.id === "content_hash")?.details
  return safeShareImageUrl(details?.shareImageUrl)
}
