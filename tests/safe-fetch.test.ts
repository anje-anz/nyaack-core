import { createServer, type Server } from "node:http"
import type { AddressInfo } from "node:net"

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

const answers = vi.hoisted(() => new Map<string, Array<{ address: string; family: number }>>())
const asked = vi.hoisted(() => [] as string[])
vi.mock("node:dns/promises", async (original) => ({
  ...(await original<typeof import("node:dns/promises")>()),
  lookup: async (host: string) => {
    asked.push(host)
    const found = answers.get(host)
    if (!found) throw Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" })
    return found
  },
}))

import { assertSafeScanUrl, guardedLookup } from "../src/security"

function connectAddress(host: string): Promise<unknown> {
  return new Promise((resolve, reject) =>
    guardedLookup(host, { all: true }, (error, address) => (error ? reject(error) : resolve(address)))
  )
}

describe("scan connection address", () => {
  beforeEach(() => {
    asked.length = 0
    answers.clear()
  })

  it("connects to the address that was checked, even if DNS changes in between", async () => {
    answers.set("rebind.example", [{ address: "93.184.216.34", family: 4 }])
    await assertSafeScanUrl("https://rebind.example/")
    answers.set("rebind.example", [{ address: "127.0.0.1", family: 4 }])
    expect(await connectAddress("rebind.example")).toEqual([{ address: "93.184.216.34", family: 4 }])
    expect(asked).toEqual(["rebind.example"])
  })

  it("refuses a private address at connect time", async () => {
    answers.set("inside.example", [{ address: "93.184.216.34", family: 4 }, { address: "10.0.0.5", family: 4 }])
    await expect(connectAddress("inside.example")).rejects.toMatchObject({ code: "target_not_allowed" })
    await expect(assertSafeScanUrl("https://inside.example/")).rejects.toMatchObject({ code: "target_not_allowed" })
  })

  it("does not remember a failed resolution", async () => {
    await expect(connectAddress("late.example")).rejects.toThrow("ENOTFOUND")
    answers.set("late.example", [{ address: "93.184.216.34", family: 4 }])
    expect(await connectAddress("late.example")).toHaveLength(1)
  })
})

describe("redirect hops", () => {
  let server: Server
  afterEach(() => new Promise<void>((resolve) => { server.close(() => resolve()) }))

  it("records every answer in order", async () => {
    vi.resetModules()
    vi.doMock("node:net", async (original) => ({ ...(await original<typeof import("node:net")>()), isIP: () => 0 }))
    const { safeScanFetch } = await import("../src/security")
    server = createServer((request, response) => {
      if (request.url === "/") response.writeHead(301, { location: "/next" }).end()
      else response.writeHead(200).end("ok")
    })
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const hops: Array<{ url: string; status: number; location?: string }> = []
    const response = await safeScanFetch(`${base}/`, { onHop: (hop) => hops.push(hop) })
    expect(await response.text()).toBe("ok")
    expect(hops).toEqual([
      { url: `${base}/`, status: 301, location: "/next" },
      { url: `${base}/next`, status: 200, location: undefined },
    ])
    vi.doUnmock("node:net")
  })
})
