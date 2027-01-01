import { describe, expect, it } from "vitest"

import { cameraScrollStops } from "../src/runtime/playwright-runtime"

describe("cameraScrollStops", () => {
  it("walks a tall page in viewport steps and stops at the cap", () => {
    const stops = cameraScrollStops(50_000, 768)
    expect(stops[0]).toBe(0)
    expect(stops[1]).toBe(768)
    expect(Math.max(...stops)).toBeLessThan(12_000)
    expect(stops.length).toBeLessThan(20)
  })

  it("uses one stop when the page is shorter than the step", () => {
    expect(cameraScrollStops(120, 768)).toEqual([0])
  })

  it("keeps a stop when the height is empty", () => {
    expect(cameraScrollStops(0, 768)).toEqual([0])
  })
})
