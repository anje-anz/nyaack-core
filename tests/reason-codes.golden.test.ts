import { describe, expect, it } from "vitest"

import { compareUaScans, type UaScanResult } from "../src/checks/redirect"
import { reduceThreatIntelSignals, type ThreatIntelNormalizedSignal } from "../src/threat-intel"

function makeUaScan(overrides: Partial<UaScanResult>): UaScanResult {
  return {
    id: "browser",
    finalUrl: "https://example.com/",
    finalHostname: "example.com",
    finalStatus: 200,
    chainLength: 1,
    title: "Example",
    contentHash: "hash-a",
    botWall: false,
    botWallKind: null,
    ...overrides,
  }
}

describe("golden reason codes", () => {
  it("flags cloaking bot-only external redirect", () => {
    const browser = makeUaScan({ id: "browser", finalHostname: "example.com" })
    const bot = makeUaScan({
      id: "googlebot",
      finalUrl: "https://malicious.example.net/phish",
      finalHostname: "malicious.example.net",
    })

    const compared = compareUaScans("example.com", browser, [bot])
    expect(compared.details.reason).toBe("bot_only_external_redirect")
    expect(compared.severity).toBe("critical")
  })

  it("downgrades single-provider confirmed into watch", () => {
    const signals: ThreatIntelNormalizedSignal[] = [
      {
        provider: "google_web_risk",
        signal: "confirmed",
        confidence: "high",
        evidence: [{ kind: "threat_type", value: "SOCIAL_ENGINEERING" }],
        provenance: {
          provider: "google_web_risk",
          source: "remote_api",
          checkedAt: "2026-01-01T00:00:00.000Z",
          cacheTtlSeconds: 600,
        },
      },
      {
        provider: "openphish_feed",
        signal: "clean",
        confidence: "low",
        evidence: [],
        provenance: {
          provider: "openphish_feed",
          source: "remote_feed",
          checkedAt: "2026-01-01T00:00:00.000Z",
          cacheTtlSeconds: 300,
        },
      },
    ]
    expect(reduceThreatIntelSignals(signals)).toEqual({
      decision: "watch",
      confidence: "high",
    })
  })

  it("promotes to confirmed when confirmed and watch corroborate", () => {
    const signals: ThreatIntelNormalizedSignal[] = [
      {
        provider: "google_web_risk",
        signal: "confirmed",
        confidence: "high",
        evidence: [{ kind: "threat_type", value: "SOCIAL_ENGINEERING" }],
        provenance: {
          provider: "google_web_risk",
          source: "remote_api",
          checkedAt: "2026-01-01T00:00:00.000Z",
          cacheTtlSeconds: 600,
        },
      },
      {
        provider: "openphish_feed",
        signal: "watch",
        confidence: "medium",
        evidence: [{ kind: "feed_entry", value: "https://example.com/phish" }],
        provenance: {
          provider: "openphish_feed",
          source: "remote_feed",
          checkedAt: "2026-01-01T00:00:00.000Z",
          cacheTtlSeconds: 300,
        },
      },
    ]
    expect(reduceThreatIntelSignals(signals)).toEqual({
      decision: "confirmed",
      confidence: "high",
    })
  })
})
