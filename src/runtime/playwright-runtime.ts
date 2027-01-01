import { createHash } from "node:crypto"

import type { Page } from "playwright"

import { detectBotWall, type BotWallKind } from "../bot-wall"
import { readScriptSignals, type RuntimeScriptSignals } from "../runtime-script-signals"
import { toUrl } from "../checks/utils"
import { compilerUserAgent } from "../compiler-ua"
import { assertSafeScanUrl } from "../security"
import { browserDeadline, orNull, withDisposableBrowser, type BrowserLimits } from "./disposable-browser"

const DOCUMENT_TIMEOUT_MS = 60_000
const READING_TIMEOUT_MS = 90_000
const SETTLE_TIMEOUT_MS = 20_000
const PHOTO_TIMEOUT_MS = 12_000
// A light page is ready in a moment, and a script that sends people away usually waits a little.
const STAY_MS = 3_000
const READ_ATTEMPTS = 5
const WALL_READ_TIMEOUT_MS = 3_000
// Some challenges let a visitor through after twenty seconds or more. They rarely do for a declared bot.
const HUMAN_WALL_WAIT_MS = 30_000
const BOT_WALL_WAIT_MS = 8_000

type RuntimeProfile = {
  id: "human_desktop" | "googlebot_desktop" | "mobile_bot"
  /** Absent for the profile that reads as the compiler itself. */
  userAgent?: string
  viewport: { width: number; height: number }
}

const RUNTIME_PROFILES: RuntimeProfile[] = [
  {
    id: "human_desktop",
    viewport: { width: 1366, height: 768 },
  },
  {
    id: "googlebot_desktop",
    userAgent: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    viewport: { width: 1366, height: 768 },
  },
  {
    id: "mobile_bot",
    userAgent: "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Mobile Safari/537.36 (compatible; AdsBot-Google-Mobile; +http://www.google.com/mobile/adsbot.html)",
    viewport: { width: 393, height: 851 },
  },
]

export type RuntimeScreenshotArtifact = {
  baselinePng: Buffer | null
  postLoadPng: Buffer | null
  baselineSha256: string | null
  postLoadSha256: string | null
  baselineBytes: number
  postLoadBytes: number
}

export type PlaywrightRuntimeArtifacts = {
  checkedUrl: string
  profiles: Array<{
    id: RuntimeProfile["id"]
    initialUrl: string
    finalUrl: string
    title: string
    domSize: number
    documentStatus: number | null
    errorResponseCount: number
    externalHosts: string[]
    lateRedirect: boolean
    botWallKind: BotWallKind | null
    botWallResolved: boolean
    requests: Array<{ url: string; method: string; resourceType: string }>
    responses: Array<{ url: string; status: number }>
    scriptSignals: RuntimeScriptSignals
    serviceWorkerRegistrationCount: number | null
    behaviorSignals?: {
      dialogCount: number
      popupCount: number
      windowOpenCount: number
    }
    screenshots: RuntimeScreenshotArtifact
  }>
}

export type BrowserDocumentResult = {
  html: string
  title: string
  status: number | null
  headers: Headers | null
  resolved: boolean
  kind: BotWallKind | null
  finalUrl: string | null
}

function headersFromRecord(record: Record<string, string> | null): Headers | null {
  if (!record) return null
  const headers = new Headers()
  for (const [key, value] of Object.entries(record)) {
    try {
      headers.set(key, value)
    } catch {
      // Ignore invalid header names from the browser stack.
    }
  }
  return headers
}

async function passBotWallIfPresent(
  page: Page,
  waitMs: number
): Promise<{ kind: BotWallKind | null; resolved: boolean }> {
  const initial = detectBotWall({
    html: await page.content().catch(() => ""),
    title: await page.title().catch(() => ""),
  })
  if (!initial.detected) return { kind: null, resolved: true }

  await page.mouse.move(140, 180).catch(() => undefined)
  await page.mouse.move(280, 240).catch(() => undefined)
  try {
    await page.waitForFunction(
      () => {
        const title = document.title.toLowerCase()
        const body = (document.body?.innerText ?? "").toLowerCase()
        return (
          !title.includes("verifying your browser")
          && !title.includes("just a moment")
          && !body.includes("we're verifying your browser")
          && !body.includes("vercel security checkpoint")
          && !("_cf_chl_opt" in window)
        )
      },
      undefined,
      { timeout: waitMs }
    )
    await page.waitForLoadState("domcontentloaded", { timeout: 8_000 }).catch(() => undefined)
  } catch {
    return { kind: initial.kind, resolved: false }
  }

  const after = detectBotWall({
    html: await page.content().catch(() => ""),
    title: await page.title().catch(() => ""),
  })
  return { kind: initial.kind, resolved: !after.detected }
}

async function openScanPage(page: Page, checkedUrl: string, waitMs: number) {
  const captured: { document: { status: number; headers: Record<string, string> } | null } = {
    document: null,
  }
  page.on("response", (response) => {
    // An iframe is a document too: only the page itself may answer for the page.
    if (!response.request().isNavigationRequest() || response.frame() !== page.mainFrame()) return
    const headers = response.headers()
    const wall = detectBotWall({ status: response.status(), headers })
    if (wall.detected) return
    captured.document = { status: response.status(), headers }
  })

  const answer = await page.goto(checkedUrl, {
    waitUntil: "domcontentloaded",
    timeout: 20_000,
  })
  const wall = await passBotWallIfPresent(page, waitMs)
  // Where the server led. A script can leave before anyone looks at the address bar.
  return { wall, servedUrl: answer?.url() ?? page.url(), lastClearDocument: () => captured.document }
}

export async function fetchDocumentThroughBrowser(url: string, limits?: BrowserLimits): Promise<BrowserDocumentResult> {
  await assertSafeScanUrl(url)
  return withDisposableBrowser(browserDeadline(limits, DOCUMENT_TIMEOUT_MS), limits?.browser, async (browser) => {
    const context = await browser.newContext({
      userAgent: compilerUserAgent(),
      viewport: RUNTIME_PROFILES[0].viewport,
      extraHTTPHeaders: { "accept-language": "en-US,en;q=0.9" },
    })
    const page = await context.newPage()
    await context.route("**/*", async (route) => {
      const requestUrl = route.request().url()
      if (requestUrl.startsWith("data:") || requestUrl.startsWith("blob:")) {
        await route.continue().catch(() => undefined)
        return
      }
      try {
        await assertSafeScanUrl(requestUrl)
        await route.continue()
      } catch {
        await route.abort("blockedbyclient").catch(() => undefined)
      }
    })
    const { wall, lastClearDocument: readDocument } = await openScanPage(page, url, HUMAN_WALL_WAIT_MS)
    const html = await page.content()
    const title = await page.title()
    const pageUrl = page.url()
    const lastClearDocument = readDocument()
    const finalUrl = wall.resolved && /^https?:\/\//i.test(pageUrl) ? pageUrl : null
    return {
      html: wall.resolved ? html : "",
      title,
      status: lastClearDocument?.status ?? null,
      headers: headersFromRecord(lastClearDocument?.headers ?? null),
      resolved: wall.resolved,
      kind: wall.kind,
      finalUrl,
    }
  })
}

const CAMERA_WAIT_MS = 8_000
const CAMERA_SCROLL_CAP = 12_000

export function cameraScrollStops(scrollHeight: number, viewportHeight: number): number[] {
  const step = Math.max(viewportHeight, 400)
  const max = Math.min(Math.max(scrollHeight, 0), CAMERA_SCROLL_CAP)
  const stops: number[] = []
  for (let y = 0; y < max; y += step) stops.push(y)
  return stops.length > 0 ? stops : [0]
}

async function waitForPaint(page: Page): Promise<void> {
  await page
    .evaluate((timeoutMs) => {
      const timeout = new Promise<void>((resolve) => setTimeout(resolve, timeoutMs))
      const fonts = document.fonts?.ready ?? Promise.resolve()
      const images = Promise.all(
        [...document.images].map(
          (img) =>
            img.complete
              ? Promise.resolve()
              : new Promise<void>((resolve) => {
                  img.addEventListener("load", () => resolve(), { once: true })
                  img.addEventListener("error", () => resolve(), { once: true })
                })
        )
      )
      return Promise.race([Promise.all([fonts, images]).then(() => undefined), timeout])
    }, CAMERA_WAIT_MS)
    .catch(() => undefined)
}

async function settleCamera(page: Page, scroll: boolean): Promise<void> {
  await waitForPaint(page)
  if (!scroll) return
  const height = await page.evaluate(() => document.documentElement?.scrollHeight ?? 0).catch(() => 0)
  const viewportHeight = page.viewportSize()?.height ?? 768
  for (const y of cameraScrollStops(height, viewportHeight)) {
    await page.evaluate((top) => window.scrollTo(0, top), y).catch(() => undefined)
    await new Promise((resolve) => setTimeout(resolve, 80))
  }
  await waitForPaint(page)
  await page.evaluate(() => window.scrollTo(0, 0)).catch(() => undefined)
}

/** A page can leave while it is read, and those are the ones that matter: wait for where it lands. */
async function readSettledPage(page: Page): Promise<{ html: string; title: string; url: string }> {
  for (let attempt = 1; ; attempt += 1) {
    await page.waitForLoadState("domcontentloaded", { timeout: 8_000 }).catch(() => undefined)
    try {
      const url = page.url()
      const html = await page.content()
      const title = await page.title()
      if (url === page.url() || attempt === READ_ATTEMPTS) return { html, title, url: page.url() }
    } catch (error) {
      if (attempt === READ_ATTEMPTS) throw error
    }
    await new Promise((resolve) => setTimeout(resolve, 250))
  }
}

function sha256Buffer(buffer: Buffer | null): string | null {
  if (!buffer || buffer.length === 0) return null
  return createHash("sha256").update(buffer).digest("hex")
}

function extractExternalHosts(urls: string[], baseHost: string): string[] {
  const hosts = new Set<string>()
  for (const raw of urls) {
    try {
      const host = new URL(raw).hostname.toLowerCase()
      if (host !== baseHost && !host.endsWith(`.${baseHost}`)) {
        hosts.add(host)
      }
    } catch {
      // Ignore invalid URLs.
    }
  }
  return [...hosts]
}

export async function collectPlaywrightRuntimeArtifacts(
  target: string,
  limits?: BrowserLimits & { photoTimeoutMs?: number; stayMs?: number; wallWaitMs?: number }
): Promise<PlaywrightRuntimeArtifacts> {
  const checkedUrl = /^https?:\/\//i.test(target) ? target : toUrl(target)
  await assertSafeScanUrl(checkedUrl)
  const baseHost = new URL(checkedUrl).hostname.toLowerCase()
  const signal = browserDeadline(limits, READING_TIMEOUT_MS)
  const profiles: PlaywrightRuntimeArtifacts["profiles"] = []

  // One browser per profile: a page that hangs or eats memory cannot spoil the next reading.
  for (const profile of RUNTIME_PROFILES) {
    profiles.push(await withDisposableBrowser(signal, limits?.browser, async (browser) => {
      const context = await browser.newContext({
        userAgent: profile.userAgent ?? compilerUserAgent(),
        viewport: profile.viewport,
        deviceScaleFactor: 1,
      })
      const page = await context.newPage()
      const requests: Array<{ url: string; method: string; resourceType: string }> = []
      const responses: Array<{ url: string; status: number }> = []
      let dialogCount = 0
      let popupCount = 0
      page.on("dialog", async (dialog) => {
        dialogCount += 1
        await dialog.dismiss().catch(() => undefined)
      })
      page.on("popup", () => {
        popupCount += 1
      })
      await page.addInitScript(() => {
        const scope = window as Window & { __nyaackOpenCount?: number }
        scope.__nyaackOpenCount = 0
        const original = window.open.bind(window)
        window.open = ((...args: Parameters<typeof window.open>) => {
          scope.__nyaackOpenCount = (scope.__nyaackOpenCount ?? 0) + 1
          return original(...args)
        }) as typeof window.open
      })
      page.on("request", (request) => {
        requests.push({
          url: request.url(),
          method: request.method(),
          resourceType: request.resourceType(),
        })
      })
      page.on("response", (response) => {
        responses.push({
          url: response.url(),
          status: response.status(),
        })
      })

      await context.route("**/*", async (route) => {
        const requestUrl = route.request().url()
        if (requestUrl.startsWith("data:") || requestUrl.startsWith("blob:")) {
          await route.continue().catch(() => undefined)
          return
        }
        try {
          await assertSafeScanUrl(requestUrl)
          await route.continue()
        } catch {
          await route.abort("blockedbyclient").catch(() => undefined)
        }
      })

      const waitMs = limits?.wallWaitMs ?? (profile.id === "human_desktop" ? HUMAN_WALL_WAIT_MS : BOT_WALL_WAIT_MS)
      const { wall, servedUrl: initialUrl, lastClearDocument } = await openScanPage(page, checkedUrl, waitMs)
      if (wall.resolved) {
        await Promise.all([
          orNull(settleCamera(page, profile.id === "human_desktop"), SETTLE_TIMEOUT_MS),
          new Promise((resolve) => setTimeout(resolve, limits?.stayMs ?? STAY_MS)),
        ])
      }
      // A challenge reloads itself for as long as it is watched, and nothing on it is judged.
      let reading = wall.resolved
        ? await readSettledPage(page)
        : (await orNull(readSettledPage(page), WALL_READ_TIMEOUT_MS)) ?? { html: "", title: "", url: page.url() }
      let serviceWorkerRegistrationCount: number | null = null
      let windowOpenCount = 0
      if (wall.resolved) {
        windowOpenCount = await page
          .evaluate(() => {
            const scope = window as Window & { __nyaackOpenCount?: number }
            return scope.__nyaackOpenCount ?? 0
          })
          .catch(() => 0)
      }
      if (profile.id === "human_desktop" && wall.resolved) {
        serviceWorkerRegistrationCount = await page
          .evaluate(async () => {
            if (!("serviceWorker" in navigator)) return 0
            const registrations = await navigator.serviceWorker.getRegistrations()
            return registrations.length
          })
          .catch(() => null)
      }

      // Last, because a page that cannot be photographed may never answer again.
      const postLoadPng = await orNull(
        page.screenshot({ type: "png", fullPage: true, scale: "css", timeout: 0 }),
        limits?.photoTimeoutMs ?? PHOTO_TIMEOUT_MS
      )
      if (wall.resolved && page.url() !== reading.url) {
        reading = (await orNull(readSettledPage(page), PHOTO_TIMEOUT_MS)) ?? { ...reading, url: page.url() }
      }
      const { html, title, url: finalUrl } = reading
      const scriptSignals = wall.resolved
        ? readScriptSignals(html)
        : { evalLikeCount: 0, decodeCount: 0, dynamicImportCount: 0, inlineScriptCount: 0 }
      const externalHosts = extractExternalHosts(
        requests.map((request) => request.url),
        baseHost
      )
      const lateRedirect = initialUrl !== finalUrl

      return {
        id: profile.id,
        initialUrl,
        finalUrl,
        title,
        domSize: html.length,
        documentStatus: lastClearDocument()?.status ?? null,
        errorResponseCount: responses.filter((response) => response.status >= 400).length,
        externalHosts,
        lateRedirect,
        botWallKind: wall.kind,
        botWallResolved: wall.resolved,
        requests: requests.slice(0, 250),
        responses: responses.slice(0, 250),
        scriptSignals,
        serviceWorkerRegistrationCount,
        behaviorSignals: wall.resolved
          ? { dialogCount, popupCount, windowOpenCount }
          : undefined,
        screenshots: {
          baselinePng: null,
          postLoadPng,
          baselineSha256: null,
          postLoadSha256: sha256Buffer(postLoadPng),
          baselineBytes: 0,
          postLoadBytes: postLoadPng?.length ?? 0,
        },
      }
    }))
  }

  return { checkedUrl, profiles }
}
