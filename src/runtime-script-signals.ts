export const RUNTIME_DYNAMIC_IMPORT_THRESHOLD = 40
export const RUNTIME_INLINE_SCRIPT_THRESHOLD = 80

export type RuntimeScriptSignals = {
  /** eval and new Function in the page's own scripts. */
  evalLikeCount: number
  dynamicImportCount: number
  inlineScriptCount: number
  /** atob and unescape. Absent on artifacts recorded before they were counted apart. */
  decodeCount?: number
  calls?: { fetch: number; xhr: number; beacon: number; websocket: number }
}

const SCRIPT_TAG = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi
const SCRIPT_TYPE = /\btype\s*=\s*["']?([^"'\s>]+)/i
const INLINE_HANDLER = /\son[a-z]+\s*=\s*(?:"([^"]*)"|'([^']*)')/gi
const RUNS_AS_SCRIPT = /javascript|ecmascript|^module$|babel/i
// Case matters: `new function () {}` is an ordinary constructor, `new Function("...")` compiles text.
const EVAL_LIKE = /\beval\s*\(|\(\s*0\s*,\s*eval\s*\)\s*\(|\[\s*["']eval["']\s*\]\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(\s*["'`]/g
// How bundlers find the global object: Function("return this")() and (0, eval)("this") run no hidden text.
const GLOBAL_OBJECT_IDIOM = /\b(?:new\s+)?Function\s*\(\s*(["'`])\s*return this;?\s*\1\s*\)|(?:\beval|\(\s*0\s*,\s*eval\s*\))\s*\(\s*(["'`])this\2\s*\)/g

function count(code: string, pattern: RegExp): number {
  return (code.match(pattern) ?? []).length
}

/** Code the page runs itself. Text that only talks about eval, and JSON blocks, stay out. */
function pageCode(html: string): { code: string; inlineScriptCount: number } {
  const parts: string[] = []
  let inlineScriptCount = 0
  const markup = html.replace(SCRIPT_TAG, (_tag, attributes: string, body: string) => {
    if (/\ssrc\s*=/i.test(attributes)) return ""
    inlineScriptCount += 1
    const type = SCRIPT_TYPE.exec(attributes)?.[1]
    if (!type || RUNS_AS_SCRIPT.test(type)) parts.push(body)
    return ""
  })
  for (const match of markup.matchAll(INLINE_HANDLER)) parts.push(match[1] ?? match[2] ?? "")
  return { code: parts.join("\n"), inlineScriptCount }
}

export function readScriptSignals(html: string): RuntimeScriptSignals {
  const { code, inlineScriptCount } = pageCode(html)
  return {
    evalLikeCount: count(code.replace(GLOBAL_OBJECT_IDIOM, ""), EVAL_LIKE),
    decodeCount: count(code, /\batob\s*\(|\bunescape\s*\(/g),
    dynamicImportCount: count(code, /\bimport\s*\(/g),
    inlineScriptCount,
    calls: {
      fetch: count(code, /\bfetch\s*\(/g),
      xhr: count(code, /\bXMLHttpRequest\b/g),
      beacon: count(code, /\bsendBeacon\s*\(/g),
      websocket: count(code, /\bnew\s+WebSocket\s*\(/g),
    },
  }
}
