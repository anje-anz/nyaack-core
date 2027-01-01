import { existsSync } from "node:fs"
import { createServer, type Server } from "node:http"
import type { AddressInfo } from "node:net"

import { chromium, type BrowserServer } from "playwright"
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest"

import { judgeDeepReading } from "../src/deep-verdict"
import { collectPlaywrightRuntimeArtifacts } from "../src/runtime/playwright-runtime"
import { withScanScope } from "../src/scan-scope"

// The pages below live on this machine, which the real guard refuses. Shared hosts are asked for, never reached.
vi.mock("../src/security", () => ({
  assertSafeScanUrl: async (url: string) => {
    const parsed = new URL(url)
    if (parsed.hostname !== "127.0.0.1" && parsed.hostname !== "localhost") throw new Error("not in this test")
    return parsed
  },
}))

const page = (body: string, title = "Shop") => `<!doctype html><title>${title}</title><h1>${title}</h1>${body}`

let server: Server
let site = ""
let elsewhere = ""

const PAGES: Record<string, (agent: string) => { status?: number; location?: string; html?: string }> = {
  "/plain": () => ({ html: page(`<script>console.log("hello")</script>`) }),
  "/busy": () => ({
    html: page(`<p>Never call eval(x).</p><script>fetch("/missing")</script>${"<script>void 0</script>".repeat(130)}`),
  }),
  "/obfuscated": () => ({ html: page(`<script>eval(atob("dm9pZCAw"))</script>`) }),
  "/dropper": () => ({
    html: page(`<script src="https://drop-kit.workers.dev/a.js"></script><script>eval(atob("dm9pZCAw"))</script>`),
  }),
  "/injected-later": () => ({
    html: page(`<script>
      addEventListener("DOMContentLoaded", () => {
        const tag = document.createElement("script")
        tag.textContent = "ev" + "al('void 0')"
        document.body.append(tag)
      })
    </script>`),
  }),
  "/late-redirect": () => ({
    html: page(`<img src="/slow.png"><script>setTimeout(() => { location.href = "${elsewhere}/plain" }, 300)</script>`),
  }),
  "/late-redirect-5": () => ({
    html: page(`<script>setTimeout(() => { location.href = "${elsewhere}/plain" }, 5)</script>`),
  }),
  "/late-redirect-60": () => ({
    html: page(`<script>setTimeout(() => { location.href = "${elsewhere}/plain" }, 60)</script>`),
  }),
  "/late-redirect-150": () => ({
    html: page(`<script>setTimeout(() => { location.href = "${elsewhere}/plain" }, 150)</script>`),
  }),
  "/late-redirect-2000": () => ({
    html: page(`<script>setTimeout(() => { location.href = "${elsewhere}/plain" }, 2000)</script>`),
  }),
  "/cloaked": (agent) => (agent.includes("Googlebot") ? { status: 302, location: `${elsewhere}/plain` } : { html: page("") }),
  "/refused-bot": (agent) => (agent.includes("Googlebot") ? { status: 403, html: page("", "Forbidden") } : { html: page("") }),
  "/stuck": () => ({ html: page(`<script>setTimeout(() => { for (;;); }, 50)</script>`) }),
  "/scareware": () => ({ html: page(`<script>setTimeout(() => alert("Your PC is infected"), 0)</script>`) }),
  "/wall": () => ({ html: page("", "Just a moment...") }),
  "/wall-that-opens": () => ({
    html: page(`<script>setTimeout(() => { document.title = "Shop" }, 700)</script>`, "Just a moment..."),
  }),
  "/cloudflare-normal": () => ({
    html: page(`<script>window.__CF$cv$params={};var s="/cdn-cgi/challenge-platform/scripts/jsd/main.js"</script>`),
  }),
}

async function read(path: string, stayMs: number | undefined = 400) {
  const artifacts = await collectPlaywrightRuntimeArtifacts(`${site}${path}`, { stayMs })
  return { artifacts, verdict: judgeDeepReading(artifacts) }
}

// Without a browser these are skipped on a laptop, but must fail in CI: a full skip looks like a pass.
describe.skipIf(!process.env.CI && !existsSync(chromium.executablePath()))("pages built to be caught, or left alone", { timeout: 60_000 }, () => {
  beforeAll(async () => {
    server = createServer((request, response) => {
      const path = request.url ?? "/"
      if (path === "/slow.png") {
        setTimeout(() => response.writeHead(404).end(), 1_500)
        return
      }
      const answer = PAGES[path]?.(request.headers["user-agent"] ?? "")
      if (!answer) {
        response.writeHead(404).end()
        return
      }
      response.writeHead(answer.status ?? 200, {
        "content-type": "text/html; charset=utf-8",
        ...(answer.location ? { location: answer.location } : {}),
      })
      response.end(answer.html ?? "")
    })
    await new Promise<void>((resolve) => server.listen(0, resolve))
    const { port } = server.address() as AddressInfo
    site = `http://127.0.0.1:${port}`
    elsewhere = `http://localhost:${port}`
  })

  afterAll(() => {
    server.closeAllConnections()
    server.close()
  })

  it.each(["/plain", "/busy", "/refused-bot", "/cloudflare-normal"])("finds nothing to check on %s", async (path) => {
    const { artifacts, verdict } = await read(path)
    expect(artifacts.profiles.every((profile) => profile.botWallResolved)).toBe(true)
    expect(verdict.signals).toEqual([])
    expect(verdict.runtimeSecurityStatus).toBe("clear")
  })

  it.each([
    ["/obfuscated", ["runtime_eval_like"]],
    ["/injected-later", ["runtime_eval_like"]],
    ["/late-redirect", ["runtime_cross_site_late_redirect"]],
    ["/late-redirect-5", ["runtime_cross_site_late_redirect"]],
    ["/late-redirect-60", ["runtime_cross_site_late_redirect"]],
    ["/late-redirect-150", ["runtime_cross_site_late_redirect"]],
    ["/cloaked", ["runtime_profile_site_divergence"]],
  ])("asks to check %s", async (path, signals) => {
    const { verdict } = await read(path)
    expect(verdict.signals).toEqual(signals)
    expect(verdict.runtimeSecurityStatus).toBe("investigate")
  })

  it("stays long enough to see a redirect that waits two seconds", async () => {
    const artifacts = await collectPlaywrightRuntimeArtifacts(`${site}/late-redirect-2000`)
    expect(judgeDeepReading(artifacts).signals).toEqual(["runtime_cross_site_late_redirect"])
  })

  it("keeps the reading when the page cannot be photographed", async () => {
    const artifacts = await collectPlaywrightRuntimeArtifacts(`${site}/obfuscated`, { photoTimeoutMs: 1, stayMs: 0 })
    expect(artifacts.profiles.map((profile) => profile.screenshots.postLoadPng)).toEqual([null, null, null])
    expect(judgeDeepReading(artifacts).signals).toEqual(["runtime_eval_like"])
  })

  it.each([
    ["the deadline", () => ({ timeoutMs: 4_000 }), "deep_runtime_timeout"],
    ["the caller", () => ({ signal: AbortSignal.timeout(4_000) }), "timeout"],
    ["the scan", () => undefined, "stopped by the reader"],
  ])("kills the browser of a stuck page when %s says stop", async (_name, limits, message) => {
    const launch = chromium.launchServer.bind(chromium)
    const servers: BrowserServer[] = []
    const spy = vi.spyOn(chromium, "launchServer").mockImplementation(async (options) => {
      const started = await launch(options)
      servers.push(started)
      return started
    })
    const startedAt = Date.now()
    try {
      const own = limits()
      const stop = new AbortController()
      if (!own) setTimeout(() => stop.abort(new Error("stopped by the reader")), 4_000)
      const read = () => collectPlaywrightRuntimeArtifacts(`${site}/stuck`, own)
      await expect(own ? read() : withScanScope(stop.signal, read)).rejects.toThrow(message)
    } finally {
      spy.mockRestore()
    }
    expect(Date.now() - startedAt).toBeLessThan(12_000)
    expect(servers).toHaveLength(1)
    const child = servers[0].process()
    expect(child.exitCode !== null || child.signalCode !== null).toBe(true)
  })

  it("waits for a wall only as long as it was told", async () => {
    const startedAt = Date.now()
    const artifacts = await collectPlaywrightRuntimeArtifacts(`${site}/wall`, { wallWaitMs: 500 })
    expect(Date.now() - startedAt).toBeLessThan(20_000)
    expect(artifacts.profiles.map((profile) => profile.botWallResolved)).toEqual([false, false, false])
    expect(judgeDeepReading(artifacts).checks.security_deep_flow_analysis.details.reason).toBe("deep_flow_blocked_by_bot_wall")
  })

  it("reads the page behind a wall that opens", async () => {
    const { artifacts, verdict } = await read("/wall-that-opens")
    expect(artifacts.profiles.map((profile) => profile.botWallResolved)).toEqual([true, true, true])
    expect(verdict.runtimeSecurityStatus).toBe("clear")
  })

  it("asks to check a page that opens with an alert", async () => {
    const { verdict } = await read("/scareware")
    expect(verdict.checks.security_runtime_behavior.severity).toBe("warning")
  })

  it("calls a page with eval and a shared host critical", async () => {
    const { verdict } = await read("/dropper")
    expect(verdict.signals).toEqual(["runtime_eval_like", "runtime_shared_host_dependency"])
    expect(verdict.runtimeSecurityStatus).toBe("critical")
  })
})
