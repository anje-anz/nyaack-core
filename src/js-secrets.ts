import { sha256 } from "./checks/utils"

export type JsSecretKind = "aws_aki" | "stripe_sk" | "github_pat" | "slack_bot" | "private_key"

export type JsSecretHit = {
  kind: JsSecretKind
  scriptPath: string
  matchHash: string
}

const PATTERNS: Array<{ kind: JsSecretKind; regex: RegExp }> = [
  { kind: "aws_aki", regex: /AKIA[0-9A-Z]{16}/g },
  { kind: "stripe_sk", regex: /sk_live_[0-9a-zA-Z]{16,}/g },
  { kind: "github_pat", regex: /ghp_[0-9A-Za-z]{20,}/g },
  { kind: "slack_bot", regex: /xoxb-[0-9A-Za-z-]{20,}/g },
  { kind: "private_key", regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
]

export function scanJsForSecrets(source: string, scriptPath: string): JsSecretHit[] {
  const hits: JsSecretHit[] = []
  for (const pattern of PATTERNS) {
    pattern.regex.lastIndex = 0
    let match = pattern.regex.exec(source)
    while (match) {
      const value = match[0]
      const index = match.index
      const windowStart = Math.max(0, index - 48)
      const prefix = source.slice(windowStart, index)
      if (/process\.env|import\.meta\.env|NEXT_PUBLIC_/i.test(prefix)) {
        match = pattern.regex.exec(source)
        continue
      }
      hits.push({
        kind: pattern.kind,
        scriptPath,
        matchHash: sha256(value),
      })
      match = pattern.regex.exec(source)
    }
  }
  return hits
}

export function extractScriptSrcs(html: string): string[] {
  const regex = /<script[^>]+src=["']([^"']+)["']/gi
  const values: string[] = []
  let match = regex.exec(html)
  while (match) {
    values.push(match[1])
    match = regex.exec(html)
  }
  return values
}

export function extractSourceMappingUrls(text: string): string[] {
  const matches = text.match(/(?:sourceMappingURL=)(\S+)/g) ?? []
  return matches
    .map((entry) => entry.replace(/^sourceMappingURL=/, "").trim())
    .filter(Boolean)
}
