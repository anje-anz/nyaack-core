import { describe, expect, it } from "vitest"

import { deceptiveDownloadLinks, riskyDownloadLinks } from "../src/checks/security"

describe("risky download links", () => {
  it("leave out what the page loads for itself", () => {
    const html = `<link rel="preload" href="/_next/static/chunks/app.js" as="script"><link rel="icon" href="data:image/svg+xml,x">
      <a href="/docs/library.js">source</a><a href="/about">about</a>`
    expect(riskyDownloadLinks(html)).toEqual([])
  })

  it("keep programs, saved scripts, and data links, once each", () => {
    const html = `<a class="b" href="/Setup.EXE?v=2">a</a><a href="/Setup.EXE?v=2">b</a>
      <a href="/run.js" download>c</a><a download="x" href="/app.apk#top">d</a><a href="data:text/html,x">e</a>`
    expect(riskyDownloadLinks(html)).toEqual(["/Setup.EXE?v=2", "/run.js", "/app.apk#top", "data:text/html,x"])
  })
})

describe("deceptive download links", () => {
  const page = "https://example.com/"

  it("do not include the many programs of a software site", () => {
    const links = ["/a.exe", "/b.msi", "/c.dmg", "/d.apk", "http://cdn.example.com/e.exe", "https://192.0.2.1/f.exe"]
    expect(deceptiveDownloadLinks(links, page)).toEqual([])
  })

  it("need the disguise and the unprotected address on the same link", () => {
    const bad = ["http://files.example.net/invoice.pdf.exe", "https://192.0.2.1/photo.jpg%20.scr?x=1"]
    expect(deceptiveDownloadLinks(["/invoice.pdf.exe", ...bad, "data:text/html,x", "http://["], page)).toEqual(bad)
  })
})
