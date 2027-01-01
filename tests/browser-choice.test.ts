import { afterEach, describe, expect, it, vi } from "vitest"

const launched = vi.hoisted(() => ({ options: [] as unknown[], missing: [] as string[] }))

vi.mock("playwright", () => ({
  chromium: {
    launchServer: async (options: { channel?: string }) => {
      launched.options.push(options)
      if (options.channel && launched.missing.includes(options.channel)) {
        throw new Error(`browserType.launchServer: Chromium distribution '${options.channel}' is not found at C:\\nowhere`)
      }
      return { wsEndpoint: () => "ws://test", kill: async () => undefined }
    },
    connect: async () => ({}),
  },
}))

import { runDeepRuntimeFlowCheck } from "../src/checks/runtime"
import { withDisposableBrowser } from "../src/runtime/disposable-browser"
import type { BrowserChoice, ScanCheckResult, ScanRuntimeContext } from "../src/types"

const open = (choice?: BrowserChoice) => withDisposableBrowser(new AbortController().signal, choice, async () => "read")

describe("the browser a scan may open", () => {
  afterEach(() => {
    launched.options = []
    launched.missing = []
  })

  it("opens the one it was given", async () => {
    await open({ kind: "managed" })
    await open({ kind: "path", executablePath: "/opt/chrome" })
    await open({ kind: "installed" })
    expect(launched.options).toEqual([
      { headless: true },
      { headless: true, executablePath: "/opt/chrome" },
      { headless: true, channel: "chrome" },
    ])
  })

  it("tries Edge when Chrome is not installed, then says what is missing", async () => {
    launched.missing = ["chrome"]
    await expect(open({ kind: "installed" })).resolves.toBe("read")
    expect(launched.options).toEqual([
      { headless: true, channel: "chrome" },
      { headless: true, channel: "msedge" },
    ])
    launched.missing = ["chrome", "msedge"]
    await expect(open({ kind: "installed" })).rejects.toThrow("msedge")
  })

  it.each([undefined, { kind: "none" } as const])("opens none for a deep scan without one", async (browser) => {
    const ctx = { domain: "example.com", targetUrl: "https://example.com/", cache: new Map(), browser } as unknown as ScanRuntimeContext
    const base = { security_deep_flow_analysis: { id: "security_deep_flow_analysis" } as ScanCheckResult }
    const [check] = await runDeepRuntimeFlowCheck(ctx, base, { force: true, deep: true })
    expect(check.details?.reason).toBe("deep_flow_browser_missing")
    expect(launched.options).toEqual([])
  })
})
