export type TakeoverEngine = {
  engine: string
  cnameSuffixes: string[]
  fingerprint: RegExp
  severity: "critical" | "warning"
  edge?: boolean
}

export const TAKEOVER_FINGERPRINTS: TakeoverEngine[] = [
  {
    engine: "AWS/S3",
    cnameSuffixes: ["s3.amazonaws.com", "s3-website", "s3-website-"],
    fingerprint: /The specified bucket does not exist|NoSuchBucket/i,
    severity: "critical",
  },
  {
    engine: "CloudFront",
    cnameSuffixes: ["cloudfront.net"],
    fingerprint: /ERROR: The request could not be satisfied|Bad request\.|Code: NoSuchDistribution/i,
    severity: "warning",
  },
  {
    engine: "Heroku",
    cnameSuffixes: ["herokuapp.com", "herokussl.com"],
    fingerprint: /No such app/i,
    severity: "critical",
  },
  {
    engine: "Vercel",
    cnameSuffixes: ["vercel.app", "now.sh"],
    fingerprint: /DEPLOYMENT_NOT_FOUND|The deployment could not be found on Vercel/i,
    severity: "critical",
  },
  {
    engine: "Netlify",
    cnameSuffixes: ["netlify.app", "netlify.com"],
    fingerprint: /Not Found - Request ID:/i,
    severity: "critical",
  },
  {
    engine: "Azure",
    cnameSuffixes: ["azurewebsites.net", "cloudapp.net", "azure-api.net", "trafficmanager.net", "blob.core.windows.net", "azureedge.net"],
    fingerprint: /404 Web Site Not Found|The specified container does not exist/i,
    severity: "critical",
  },
  {
    engine: "Shopify",
    cnameSuffixes: ["myshopify.com"],
    fingerprint: /Sorry, this shop is currently unavailable/i,
    severity: "critical",
  },
  {
    engine: "Fastly",
    cnameSuffixes: ["fastly.net"],
    fingerprint: /Fastly error: unknown domain/i,
    severity: "critical",
  },
  {
    engine: "HubSpot",
    cnameSuffixes: ["hubspot.net", "hs-sites.com"],
    fingerprint: /Domain not found|This page isn't available/i,
    severity: "warning",
  },
  {
    engine: "Zendesk",
    cnameSuffixes: ["zendesk.com"],
    fingerprint: /Help Center Closed/i,
    severity: "warning",
  },
  {
    engine: "GitHub Pages",
    cnameSuffixes: ["github.io"],
    fingerprint: /There isn't a GitHub Pages site here/i,
    severity: "warning",
    edge: true,
  },
]

export function matchTakeoverEngine(cnameTarget: string): TakeoverEngine | null {
  const target = cnameTarget.toLowerCase().replace(/\.$/, "")
  return (
    TAKEOVER_FINGERPRINTS.find((engine) =>
      engine.cnameSuffixes.some((suffix) => {
        const needle = suffix.toLowerCase()
        if (needle.includes(".")) return target === needle || target.endsWith(`.${needle}`)
        return target.includes(needle)
      })
    ) ?? null
  )
}

export function matchTakeoverFingerprint(engine: TakeoverEngine, body: string): boolean {
  return engine.fingerprint.test(body)
}

export type TakeoverVerdict = "confirmed" | "watch" | "clear"

export function takeoverVerdict(params: {
  engine: TakeoverEngine | null
  fingerprintHit: boolean
  targetNxdomain: boolean
}): TakeoverVerdict {
  if (!params.engine) return "clear"
  if (params.fingerprintHit && !params.engine.edge) return "confirmed"
  if (params.fingerprintHit && params.engine.edge) return "watch"
  if (params.targetNxdomain) return "watch"
  return "clear"
}
