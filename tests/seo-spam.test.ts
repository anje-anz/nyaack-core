import { describe, expect, it } from "vitest"

import { seoSpamSignals } from "../src/checks/security"

const found = (html: string) =>
  Object.entries(seoSpamSignals(html))
    .filter(([, hit]) => hit)
    .map(([name]) => name)

describe("SEO spam words", () => {
  it.each([
    ["a pharmacy", "<h1>Your local pharmacy</h1>"],
    ["words that contain a drug or a bet", `<p>Ask a specialist</p><div style="display:none">a better alphabet</div>`],
    ["interface texts inside a script", `<script>self.x = {"pharmaSpam":"viagra","b":"hacked by"}</script><p>Hello</p>`],
  ])("leaves %s alone", (_name, html) => {
    expect(found(html)).toEqual([])
  })

  it("still finds what a hacked page shows", () => {
    expect(found("<a>Buy Viagra online</a>")).toEqual(["pharmaSpam"])
    expect(found(`<div style="display:none">best casino</div>`)).toEqual(["hiddenKeywordSpam"])
    expect(found("<h1>Hacked by someone</h1>")).toEqual(["hackedKeywords"])
    expect(found(`<meta http-equiv="refresh" content="0;url=https://other.example">`)).toEqual(["sneakyRedirect"])
  })
})
