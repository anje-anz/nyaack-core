import { createServer } from "node:http"
import type { AddressInfo } from "node:net"

import { beforeEach, describe, expect, it, vi } from "vitest"

const dns = vi.hoisted(() => ({ cancelled: 0, asked: 0 }))

// A resolver that never answers, until it is cancelled.
vi.mock("node:dns/promises", async (original) => {
  const hang = () => new Promise<never>(() => undefined)
  class Resolver {
    private waiting: Array<(error: Error) => void> = []
    private ask = () => {
      dns.asked += 1
      return new Promise<never>((_, reject) => this.waiting.push(reject))
    }
    resolve4 = this.ask
    resolve6 = this.ask
    resolveNs = this.ask
    resolveMx = this.ask
    resolveTxt = this.ask
    resolveCaa = this.ask
    resolveCname = this.ask
    reverse = this.ask
    cancel() {
      dns.cancelled += 1
      for (const reject of this.waiting.splice(0)) reject(Object.assign(new Error("ECANCELLED"), { code: "ECANCELLED" }))
    }
  }
  return { ...(await original<typeof import("node:dns/promises")>()), Resolver, lookup: hang }
})

import { untilDeadline } from "../src/crtsh"
import { runDomainScan } from "../src/runner"
import { scanSignal, timeLimit, untilStopped, withScanScope } from "../src/scan-scope"
import { resolvesToPrivateIp, safeScanFetch } from "../src/security"

const reason = new Error("stopped by the reader")
const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

describe("stopping a scan", () => {
  beforeEach(() => {
    dns.cancelled = 0
    dns.asked = 0
  })

  it("fails at once with the reason, cancels its DNS and sends nothing more", async () => {
    const stop = new AbortController()
    const events: string[] = []
    const scan = runDomainScan("example.com", (event) => events.push(event.type), { scanMode: "passive", signal: stop.signal })
    await pause(50)
    expect(dns.asked).toBeGreaterThan(0)
    expect(events).toContain("check_started")
    const before = events.length
    const startedAt = Date.now()
    stop.abort(reason)
    await expect(scan).rejects.toBe(reason)
    expect(Date.now() - startedAt).toBeLessThan(500)
    expect(dns.cancelled).toBe(1)
    await pause(100)
    expect(events).toHaveLength(before)
  })

  it("does not start when it was stopped before", async () => {
    const report = vi.fn()
    await expect(runDomainScan("example.com", report, { signal: AbortSignal.abort(reason) })).rejects.toBe(reason)
    expect(report).not.toHaveBeenCalled()
    expect(dns.asked).toBe(0)
  })

  it("closes a request that is waiting for an answer", async () => {
    let closed: () => void = () => undefined
    const gone = new Promise<void>((resolve) => (closed = resolve))
    const server = createServer((request) => request.socket.on("close", closed))
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
    const { port } = server.address() as AddressInfo
    const stop = new AbortController()
    const scan = withScanScope(stop.signal, () => fetch(`http://127.0.0.1:${port}/`, { signal: timeLimit(30_000) }))
    setTimeout(() => stop.abort(reason), 100)
    await expect(scan).rejects.toBe(reason)
    await gone
    server.close()
  })

  it("never takes a stopped lookup for a public address", async () => {
    const stop = new AbortController()
    let answer: unknown = "waiting"
    const scan = withScanScope(stop.signal, async () => {
      answer = await resolvesToPrivateIp("inside.example").catch((error: unknown) => error)
      await expect(safeScanFetch("https://inside.example/")).rejects.toBe(reason)
    })
    setTimeout(() => stop.abort(reason), 50)
    await expect(scan).rejects.toBe(reason)
    await pause(20)
    expect(answer).toBe(reason)
  })

  it("leaves a shared answer to the scans that still wait for it", async () => {
    let answer: (value: string) => void = () => undefined
    const shared = new Promise<string>((resolve) => (answer = resolve))
    const wait = () => untilDeadline(shared, Date.now() + 5_000, "late")
    const stop = new AbortController()
    const stopped = withScanScope(stop.signal, wait)
    const other = withScanScope(new AbortController().signal, wait)
    stop.abort(reason)
    await expect(stopped).rejects.toBe(reason)
    answer("certificates")
    await expect(other).resolves.toBe("certificates")
  })

  it("keeps two scans apart", async () => {
    const one = new AbortController()
    const two = new AbortController()
    const seen = await Promise.all([
      withScanScope(one.signal, async () => (await pause(10), scanSignal())),
      withScanScope(two.signal, async () => (await pause(5), scanSignal())),
    ])
    expect(seen).toEqual([one.signal, two.signal])
    expect(scanSignal()).toBeUndefined()
    await expect(untilStopped(Promise.resolve(1))).resolves.toBe(1)
  })
})
