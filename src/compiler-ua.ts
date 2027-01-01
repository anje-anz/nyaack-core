import { version } from "../package.json"

/** Written on every saved scan, so an old reading can be told from a current one. */
export const CORE_VERSION = version

/** Where a site owner who finds a local copy in the logs can read what it is. */
const PROJECT_URL = "https://github.com/anje-anz/nyaack-core"

/** A copy that nobody configured says so. It must not pass for the official compiler. */
export const LOCAL_USER_AGENT = `nyaack-local/${version} (+${PROJECT_URL})`

// On the process, not in this module: a bundler may load the module more than once.
const IDENTITY = Symbol.for("nyaack.compiler.identity")
const store = globalThis as { [IDENTITY]?: string }

/** Once per process, before the first scan. */
export function configureCompiler(options: { userAgent: string }): void {
  const userAgent = options.userAgent.trim()
  if (!userAgent) throw new Error("configureCompiler needs a user agent")
  store[IDENTITY] = userAgent
}

/** Public identity of the compiler. Cloaking checks keep their own comparison profiles. */
export function compilerUserAgent(): string {
  return store[IDENTITY] ?? LOCAL_USER_AGENT
}
