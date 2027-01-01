import { describe, expect, it } from "vitest"

import { countDohDsAnswers, countSpfLookups } from "../src/checks/email-dns"
import { classifyExposedSample, evaluateSecurityTxt } from "../src/checks/exposure"
import { newHostsVsPrevious, parseCrtshHosts } from "../src/crtsh"
import { scanJsForSecrets } from "../src/js-secrets"
import { scanResultToJson, scanResultToMarkdown } from "../src/report-markdown"
import {
  matchTakeoverEngine,
  matchTakeoverFingerprint,
  takeoverVerdict,
} from "../src/takeover"

describe("crt.sh parser", () => {
  it("splits multiline name_value, skips wildcards, and respects the cap", () => {
    const hosts = parseCrtshHosts(
      [
        { common_name: "www.example.com", name_value: "www.example.com\napi.example.com" },
        { name_value: "*.example.com,cdn.example.com" },
        { common_name: "other.net" },
      ],
      "example.com",
      2
    )
    expect(hosts).toEqual(["www.example.com", "api.example.com"])
    expect(hosts.every((host) => !host.includes("*"))).toBe(true)
    expect(
      parseCrtshHosts(
        [
          { common_name: "www.example.com", name_value: "www.example.com\napi.example.com" },
          { name_value: "*.example.com,cdn.example.com" },
        ],
        "example.com",
        Number.MAX_SAFE_INTEGER
      )
    ).toEqual(["www.example.com", "api.example.com", "cdn.example.com"])
  })

  it("reports hosts new vs the previous scan", () => {
    expect(newHostsVsPrevious(["www.example.com", "api.example.com"], ["www.example.com"])).toEqual([
      "api.example.com",
    ])
  })
})

describe("takeover fingerprints", () => {
  it("confirms S3 NoSuchBucket and ignores SPA HTML", () => {
    const engine = matchTakeoverEngine("missing.s3.amazonaws.com")
    expect(engine?.engine).toBe("AWS/S3")
    expect(matchTakeoverFingerprint(engine!, "<Error><Code>NoSuchBucket</Code></Error>")).toBe(true)
    expect(matchTakeoverFingerprint(engine!, "<!doctype html><html><body>app root</body></html>")).toBe(false)
    expect(takeoverVerdict({ engine, fingerprintHit: true, targetNxdomain: false })).toBe("confirmed")
  })

  it("keeps GitHub Pages as watch, not confirmed", () => {
    const engine = matchTakeoverEngine("user.github.io")
    expect(engine?.edge).toBe(true)
    expect(
      takeoverVerdict({
        engine,
        fingerprintHit: true,
        targetNxdomain: false,
      })
    ).toBe("watch")
  })

  it("treats NXDOMAIN on the CNAME target as watch", () => {
    const engine = matchTakeoverEngine("gone.herokuapp.com")
    expect(takeoverVerdict({ engine, fingerprintHit: false, targetNxdomain: true })).toBe("watch")
  })
})

describe("JS secret regex", () => {
  it("matches live AWS keys and skips process.env placeholders", () => {
    const hits = scanJsForSecrets('const k = "AKIAIOSFODNN7EXAMPLE";', "/app.js")
    expect(hits).toHaveLength(1)
    expect(hits[0]?.kind).toBe("aws_aki")
    expect(hits[0]?.matchHash).toHaveLength(64)
    expect(JSON.stringify(hits)).not.toContain("AKIA")

    const skipped = scanJsForSecrets("const k = process.env.AWS_KEY || process.env.AWS_ACCESS_KEY_ID", "/env.js")
    expect(skipped).toHaveLength(0)
    const nearby = scanJsForSecrets('const k = process.env.AWS_KEY || "AKIAIOSFODNN7EXAMPLE"', "/env.js")
    expect(nearby).toHaveLength(0)
  })
})

describe("SPF lookup count", () => {
  it("counts include/a/mx/redirect and flags +all", () => {
    const over = countSpfLookups(
      "v=spf1 include:a include:b include:c include:d include:e include:f include:g include:h include:i include:j include:k ~all"
    )
    expect(over.lookups).toBe(11)
    expect(countSpfLookups("v=spf1 include:_spf.google.com +all").plusAll).toBe(true)
    expect(countSpfLookups("v=spf1 include:_spf.google.com ~all").lookups).toBe(1)
  })
})

describe("DNSSEC DoH parser", () => {
  it("counts DS answers (type 43) only", () => {
    expect(countDohDsAnswers({ Answer: [{ type: 43, data: "example" }, { type: 1, data: "93.184.216.34" }] })).toBe(1)
    expect(countDohDsAnswers({ Status: 3 })).toBe(0)
  })
})

describe("security.txt missing is not a warning", () => {
  it("does not increment issueCount when the file is absent", () => {
    expect(evaluateSecurityTxt(false, false)).toEqual({
      issueCount: 0,
      severity: "ok",
      reason: "security_txt_missing",
    })
    expect(evaluateSecurityTxt(true, false).issueCount).toBe(1)
    expect(evaluateSecurityTxt(true, true).issueCount).toBe(0)
    expect(evaluateSecurityTxt(true, true, true).reason).toBe("security_txt_expired")
  })

  it("fingerprints git config without treating SPA HTML as exposed", () => {
    expect(classifyExposedSample("/.git/config", 200, "text/plain", "[core]\n\trepositoryformatversion = 0\n")).toBe(true)
    expect(classifyExposedSample("/.git/config", 200, "text/html", "<html>spa</html>")).toBe(false)
    expect(classifyExposedSample("/.svn/entries", 200, "text/plain", "12\n")).toBe(true)
  })
})

describe("markdown report", () => {
  it("omits findings and secret bodies", () => {
    const markdown = scanResultToMarkdown({
      domain: "example.com",
      riskLevel: "WARNING",
      trustScore: 80,
      checks: [
        {
          id: "security_js_secrets",
          category: "Security",
          name: "JS",
          priority: "high",
          status: "done",
          issueCount: 1,
          severity: "critical",
          summary: "Possibili secret nel JS: aws_aki",
          details: {
            reason: "js_secrets_hit",
            findings: [{ kind: "aws_aki", scriptPath: "/app.js", matchHash: "abc", secret: "AKIAIOSFODNN7EXAMPLE" }],
          },
        },
      ],
    })
    expect(markdown).toContain("js_secrets_hit")
    expect(markdown).toContain("fact")
    expect(markdown).not.toContain("AKIA")
    expect(markdown).not.toContain("/app.js")
  })
})

describe("json report", () => {
  it("exports reason codes without secret bodies", () => {
    const json = scanResultToJson({
      domain: "example.com",
      scanMode: "hybrid",
      riskLevel: "WARNING",
      trustScore: 80,
      verdictSentence: "1 fatto: secret nel JavaScript",
      checks: [
        {
          id: "security_js_secrets",
          category: "Security",
          name: "JS",
          priority: "high",
          status: "done",
          issueCount: 1,
          severity: "critical",
          summary: "Possibili secret nel JS: aws_aki",
          details: {
            reason: "js_secrets_hit",
            findings: [{ kind: "aws_aki", scriptPath: "/app.js", matchHash: "abc", secret: "AKIAIOSFODNN7EXAMPLE" }],
          },
        },
      ],
    })
    expect(json).toContain("js_secrets_hit")
    expect(json).toContain("security_js_secrets")
    expect(json).not.toContain("AKIA")
    expect(json).not.toContain("/app.js")
  })
})
