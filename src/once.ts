import { readLimitedText } from "./limited-text"
import { isBotWallResponse } from "./bot-wall"
import { safeScanFetch } from "./security"
import type { ScanRuntimeContext } from "./types"

/** Run a read once per scan. A failed read is forgotten, so the next check may try again. */
export function once<T>(ctx: ScanRuntimeContext, key: string, read: () => Promise<T>): Promise<T> {
  const cacheKey = `once:${key}`
  const known = ctx.cache.get(cacheKey) as Promise<T> | undefined
  if (known) return known
  const value = read()
  ctx.cache.set(cacheKey, value)
  value.catch(() => {
    if (ctx.cache.get(cacheKey) === value) ctx.cache.delete(cacheKey)
  })
  return value
}

const SCRIPT_BYTE_LIMIT = 256 * 1024

/** Body of a first-party script, or null when it did not answer with content. */
export function readFirstPartyScript(ctx: ScanRuntimeContext, url: string): Promise<string | null> {
  return once(ctx, `script:${url}`, async () => {
    const response = await safeScanFetch(url, { method: "GET", sameOriginOnly: true })
    if (response.status < 200 || response.status >= 300 || isBotWallResponse(response)) {
      await response.body?.cancel().catch(() => undefined)
      return null
    }
    return readLimitedText(response, SCRIPT_BYTE_LIMIT)
  })
}
