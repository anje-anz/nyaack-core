import { pathToFileURL } from "node:url"
import { parseArgs } from "node:util"

import { CORE_VERSION } from "./compiler-ua"
import { runDomainScan } from "./runner"
import { ScanTargetError, validateAndNormalizeScanTarget } from "./security"
import { configureServices } from "./services"
import type { ScanCheckResult, ScanResult } from "./types"

const HELP = `nyaack ${CORE_VERSION}

Usage: nyaack <domain or URL> [options]

  --passive            DNS, TLS, redirects, headers and the page. No certificate archives, sitemap or scripts.
  --json               Print the whole result as JSON.
  --fail-on <level>    Exit with 1 when something is at this level or above: warning, critical.
  --help               Show this text.

Exit codes: 0 read, 1 above the --fail-on level, 2 nothing could be read.

Optional services, all off until you set them:
  CERTSPOTTER_API_KEY       more certificate lookups (without a key: a few an hour)
  GOOGLE_WEB_RISK_API_KEY   Google Web Risk
  OPENPHISH_FEED_URL        OpenPhish feed (its free feed is not for commercial use)
  NYAACK_IPWHOIS=1          country and network of the server, from ipwho.is
  NYAACK_CRTSH=1            crt.sh as a second certificate archive (personal, non-commercial use)
`

/** A check that gave no answer. It is neither good nor bad news. */
export function isUnread(check: ScanCheckResult): boolean {
  return check.status === "failed" || check.details?.signalType === "technical_failure"
}

export const READ_PROOF = ["hosting_ip", "status_code"]

/** With neither an address nor a page there is nothing to judge. */
export function nothingRead(result: ScanResult): boolean {
  return !result.checks.some((check) => READ_PROOF.includes(check.id) && check.status === "done" && !isUnread(check))
}

export function exitCode(result: ScanResult, failOn: string | undefined): 0 | 1 | 2 {
  if (nothingRead(result)) return 2
  const levels = failOn === "critical" ? ["critical"] : failOn === "warning" ? ["critical", "warning"] : []
  return result.checks.some((check) => !isUnread(check) && check.issueCount > 0 && levels.includes(check.severity)) ? 1 : 0
}

/** A site writes part of these texts. Control characters could redraw the terminal. */
function plain(text: string): string {
  return text.replace(/[\u0000-\u001f\u007f-\u009f]/g, " ")
}

export function report(result: ScanResult): string {
  const unread = result.checks.filter(isUnread)
  const found = result.checks.filter((check) => !isUnread(check) && check.issueCount > 0)
  const section = (title: string, checks: ScanCheckResult[]) =>
    checks.length ? ["", `${title} (${checks.length})`, ...checks.map((check) => `  ${check.name}: ${plain(check.summary)}`)] : []
  return [
    `${result.targetUrl ?? result.domain}`,
    `${result.scanMode}, compiled on this computer with nyaack ${CORE_VERSION}`,
    ...section("Critical", found.filter((check) => check.severity === "critical")),
    ...section("Warning", found.filter((check) => check.severity === "warning")),
    ...section("Not read", unread),
    ...section("Not configured", result.checks.filter((check) => String(check.details?.reason ?? "").endsWith("_not_configured"))),
    "",
    `${result.checks.length} checks. No finding is not proof that a site is safe.`,
  ].join("\n")
}

export async function main(args: string[]): Promise<number> {
  let parsed
  try {
    parsed = parseArgs({
      args,
      allowPositionals: true,
      options: {
        passive: { type: "boolean" },
        json: { type: "boolean" },
        help: { type: "boolean" },
        "fail-on": { type: "string" },
      },
    })
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Unknown option")
    return 2
  }
  const { values, positionals } = parsed
  const failOn = values["fail-on"]
  if (values.help) {
    console.log(HELP)
    return 0
  }
  if (positionals.length !== 1 || (failOn !== undefined && failOn !== "warning" && failOn !== "critical")) {
    console.error(HELP)
    return 2
  }

  configureServices(() => ({
    certSpotterKey: process.env.CERTSPOTTER_API_KEY,
    googleWebRiskKey: process.env.GOOGLE_WEB_RISK_API_KEY,
    openPhishFeedUrl: process.env.OPENPHISH_FEED_URL,
    ipWhois: process.env.NYAACK_IPWHOIS === "1",
    crtSh: process.env.NYAACK_CRTSH === "1",
  }))

  const stop = new AbortController()
  const onInterrupt = () => stop.abort(new Error("Stopped"))
  process.once("SIGINT", onInterrupt)
  try {
    const target = await validateAndNormalizeScanTarget(positionals[0])
    const result = await runDomainScan(target.hostname, undefined, {
      targetUrl: target.inputUrl,
      scanMode: values.passive ? "passive" : "hybrid",
      signal: stop.signal,
    })
    console.log(values.json ? JSON.stringify(result, null, 2) : report(result))
    return exitCode(result, failOn)
  } catch (error) {
    console.error(error instanceof ScanTargetError || stop.signal.aborted ? (error as Error).message : error)
    return 2
  } finally {
    process.removeListener("SIGINT", onInterrupt)
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  void main(process.argv.slice(2)).then((code) => {
    process.exitCode = code
  })
}
