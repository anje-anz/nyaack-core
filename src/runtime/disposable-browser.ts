import { chromium, type Browser, type BrowserServer } from "playwright"

import { finishBeforeStop, scanSignal } from "../scan-scope"
import type { BrowserChoice } from "../types"

const KILL_WAIT_MS = 5_000

export const BROWSER_TIMEOUT_MESSAGE = "deep_runtime_timeout"

export type BrowserLimits = {
  /** Stops the work and kills the browser. */
  signal?: AbortSignal
  timeoutMs?: number
  /** Absent means the one Playwright downloaded. */
  browser?: BrowserChoice
}

const INSTALLED_CHANNELS = ["chrome", "msedge"] as const

async function launch(choice: BrowserChoice): Promise<BrowserServer> {
  if (choice.kind === "none") throw new Error("browser_not_available")
  if (choice.kind === "path") return chromium.launchServer({ headless: true, executablePath: choice.executablePath })
  if (choice.kind === "managed") return chromium.launchServer({ headless: true })
  let failure: unknown
  for (const channel of INSTALLED_CHANNELS) {
    try {
      return await chromium.launchServer({ headless: true, channel })
    } catch (error) {
      failure = error
    }
  }
  throw failure
}

/** One signal for the caller's stop, the scan's stop and the deadline. */
export function browserDeadline(limits: BrowserLimits | undefined, defaultMs: number): AbortSignal {
  const deadline = new AbortController()
  setTimeout(() => deadline.abort(new Error(BROWSER_TIMEOUT_MESSAGE)), limits?.timeoutMs ?? defaultMs).unref()
  const ends = [deadline.signal, limits?.signal, scanSignal()].filter((item): item is AbortSignal => Boolean(item))
  return AbortSignal.any(ends)
}

/** Resolves to null when the work fails or takes too long. The work itself is not stopped. */
export async function orNull<T>(work: Promise<T>, timeoutMs: number): Promise<T | null> {
  let timer: NodeJS.Timeout | undefined
  try {
    return await Promise.race([
      work,
      new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), timeoutMs)
      }),
    ])
  } catch {
    return null
  } finally {
    clearTimeout(timer)
  }
}

/**
 * Lends a browser that never outlives the work. A stuck page does not answer close(),
 * so the process is killed: launchServer is the only launch that gives access to it.
 */
export function withDisposableBrowser<T>(
  signal: AbortSignal,
  choice: BrowserChoice | undefined,
  work: (browser: Browser) => Promise<T>
): Promise<T> {
  return finishBeforeStop(lendBrowser(signal, choice ?? { kind: "managed" }, work))
}

async function lendBrowser<T>(signal: AbortSignal, choice: BrowserChoice, work: (browser: Browser) => Promise<T>): Promise<T> {
  signal.throwIfAborted()
  const server = await launch(choice)
  let onAbort: (() => void) | undefined
  try {
    signal.throwIfAborted()
    return await Promise.race([
      chromium.connect(server.wsEndpoint()).then(work),
      new Promise<never>((_, reject) => {
        onAbort = () => reject(signal.reason)
        signal.addEventListener("abort", onAbort, { once: true })
      }),
    ])
  } finally {
    if (onAbort) signal.removeEventListener("abort", onAbort)
    await orNull(server.kill(), KILL_WAIT_MS)
  }
}
