import { beforeEach, describe, expect, it, vi } from "vitest"

import { runPwaChecks } from "../src/checks/pwa"
import type { ScanCheckResult, ScanRuntimeContext } from "../src/types"

const answer = vi.hoisted(() => ({ next: (): Response => new Response(null, { status: 404 }) }))

vi.mock("../src/security", () => ({
  assertSafeScanUrl: async (url: string) => new URL(url),
  safeScanFetch: async () => answer.next(),
}))

async function manifestReason(next: () => Response) {
  answer.next = next
  const ctx = {
    domain: "shop.test",
    hostname: "shop.test",
    targetUrl: "https://shop.test/",
    cache: new Map(),
  } as unknown as ScanRuntimeContext
  const base = { content_web_manifest: { id: "content_web_manifest", details: {} } as unknown as ScanCheckResult }
  const [item] = await runPwaChecks(ctx, base)
  return item.details
}

describe("web manifest", () => {
  beforeEach(() => {
    answer.next = () => new Response(null, { status: 404 })
  })

  it("tells a present manifest from an absent one", async () => {
    expect(await manifestReason(() => Response.json({ name: "Shop" }))).toMatchObject({ reason: "pwa_manifest_present" })
    expect(await manifestReason(() => new Response(null, { status: 404 }))).toMatchObject({ reason: "pwa_manifest_absent" })
    expect(await manifestReason(() => new Response("<h1>Shop</h1>"))).toMatchObject({ reason: "pwa_manifest_absent" })
  })

  it.each([
    ["a refusal", () => new Response(null, { status: 429 })],
    ["a server error", () => new Response(null, { status: 503 })],
    ["a wall", () => new Response("<title>Vercel Security Checkpoint</title>")],
    ["a broken connection", () => { throw new Error("socket closed") }],
  ])("does not call the manifest absent after %s", async (_name, next) => {
    expect(await manifestReason(next)).toMatchObject({
      reason: "pwa_manifest_unavailable",
      signalType: "technical_failure",
    })
  })
})
