import type { ScanCheckResult, ScanRuntimeContext } from "../types"

export function createCheckList(ctx: ScanRuntimeContext): ScanCheckResult[] {
  const results: ScanCheckResult[] = []
  results.push = function pushTracked(...items: ScanCheckResult[]) {
    for (const item of items) {
      ctx.onCheckFinished?.(item)
    }
    return Array.prototype.push.apply(this, items)
  }
  return results
}

export function withCheckStart(
  ctx: ScanRuntimeContext,
  base: Record<string, ScanCheckResult>
): Record<string, ScanCheckResult> {
  const started = new Set<string>()
  return new Proxy(base, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver)
      if (typeof prop === "string" && value && typeof value === "object" && "id" in value && !started.has(prop)) {
        started.add(prop)
        ctx.onCheckStarted?.(prop)
      }
      return value
    },
  })
}

export function emitFinishedChecks(ctx: ScanRuntimeContext, items: ScanCheckResult[]): ScanCheckResult[] {
  for (const item of items) {
    ctx.onCheckFinished?.(item)
  }
  return items
}
