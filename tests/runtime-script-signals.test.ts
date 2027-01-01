import { describe, expect, it } from "vitest"

import { readScriptSignals } from "../src/runtime-script-signals"

describe("script signals of a page", () => {
  it.each([
    ["eval", `<script>eval(x)</script>`],
    ["indirect eval", `<script>(0, eval)(x)</script>`],
    ["eval by name", `<script>window["eval"](x)</script>`],
    ["new Function", `<script>new Function("return 1")()</script>`],
    ["Function without new", `<script>Function("return 1")()</script>`],
    ["an inline handler", `<img src="x" onerror="eval(name)">`],
    ["a module", `<script type="module">eval(x)</script>`],
  ])("counts %s once", (_name, html) => {
    expect(readScriptSignals(html).evalLikeCount).toBe(1)
  })

  it.each([
    ["an ordinary constructor", `<script>var a = new function () { this.b = 1 }</script>`],
    ["text about eval", `<p>Never call eval(x) or new Function("x").</p>`],
    ["a JSON block", `<script type="application/json">{"body":"eval(x)"}</script>`],
    ["a longer name", `<script>medieval(x); isFunction("a")</script>`],
    ["the bundler's way to the global object", `<script>this||Function("return this")();new Function('return this;')();(0,eval)("this")</script>`],
    ["decoding", `<script>atob("YQ=="); unescape("%61")</script>`],
  ])("does not count %s", (_name, html) => {
    expect(readScriptSignals(html).evalLikeCount).toBe(0)
  })

  it("keeps the other counts apart", () => {
    const signals = readScriptSignals(`
      <script src="/a.js"></script>
      <script>atob(x); import("./b.js"); fetch("/c"); navigator.sendBeacon("/d"); new WebSocket("wss://e")</script>
    `)
    expect(signals).toEqual({
      evalLikeCount: 0,
      decodeCount: 1,
      dynamicImportCount: 1,
      inlineScriptCount: 1,
      calls: { fetch: 1, xhr: 0, beacon: 1, websocket: 1 },
    })
  })
})
