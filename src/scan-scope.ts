import { AsyncLocalStorage } from "node:async_hooks"
import { Resolver } from "node:dns/promises"

/**
 * What belongs to one scan and must stop with it. Every network read asks here,
 * so a check cannot forget to pass the signal on.
 */
type ScanScope = {
  signal: AbortSignal | undefined
  resolver: Resolver
  closing: Set<Promise<unknown>>
}

const scopes = new AsyncLocalStorage<ScanScope>()

export function scanSignal(): AbortSignal | undefined {
  return scopes.getStore()?.signal
}

/** The resolver of this scan, or null outside one. Cancelling it ends only the questions of this scan. */
export function scanResolver(): Resolver | null {
  return scopes.getStore()?.resolver ?? null
}

/** A deadline that also ends when the scan, or the caller, stops. */
export function timeLimit(timeoutMs: number, signal?: AbortSignal | null): AbortSignal {
  const ends = [AbortSignal.timeout(timeoutMs), signal, scanSignal()].filter((item): item is AbortSignal => Boolean(item))
  return ends.length === 1 ? ends[0] : AbortSignal.any(ends)
}

/** Frees whoever waits when the scan stops. The work itself goes on: another scan may be waiting for it too. */
export function untilStopped<T>(work: Promise<T>, signal: AbortSignal | undefined = scanSignal()): Promise<T> {
  if (!signal) return work
  return new Promise((resolve, reject) => {
    const stop = () => reject(signal.reason)
    if (signal.aborted) stop()
    else signal.addEventListener("abort", stop, { once: true })
    work.then(resolve, reject).finally(() => signal.removeEventListener("abort", stop))
  })
}

/** Work that must be over before a stopped scan gives back control, such as closing a browser. */
export function finishBeforeStop<T>(work: Promise<T>): Promise<T> {
  const closing = scopes.getStore()?.closing
  if (closing) {
    const done = work.then(
      () => undefined,
      () => undefined
    )
    closing.add(done)
    void done.then(() => closing.delete(done))
  }
  return work
}

/** Runs a scan that fails with the signal's reason as soon as it is stopped, with nothing of its own left open. */
export async function withScanScope<T>(signal: AbortSignal | undefined, work: () => Promise<T>): Promise<T> {
  signal?.throwIfAborted()
  const scope: ScanScope = { signal, resolver: new Resolver(), closing: new Set() }
  const cancelDns = () => scope.resolver.cancel()
  signal?.addEventListener("abort", cancelDns, { once: true })
  try {
    return await untilStopped(scopes.run(scope, work), signal)
  } catch (error) {
    if (signal?.aborted) await Promise.all(scope.closing)
    throw error
  } finally {
    signal?.removeEventListener("abort", cancelDns)
  }
}
