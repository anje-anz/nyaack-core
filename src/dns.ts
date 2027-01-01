import * as dns from "node:dns/promises"

import { scanResolver, scanSignal, untilStopped } from "./scan-scope"

/** The DNS questions of a scan. They end with it. Outside a scan they use the resolver of the process. */
function source(): Pick<dns.Resolver, "resolve4" | "resolve6" | "resolveNs" | "resolveMx" | "resolveTxt" | "resolveCaa" | "resolveCname" | "reverse"> {
  scanSignal()?.throwIfAborted()
  return scanResolver() ?? dns
}

export const resolve4 = async (name: string) => source().resolve4(name)
export const resolve6 = async (name: string) => source().resolve6(name)
export const resolveNs = async (name: string) => source().resolveNs(name)
export const resolveMx = async (name: string) => source().resolveMx(name)
export const resolveTxt = async (name: string) => source().resolveTxt(name)
export const resolveCaa = async (name: string) => source().resolveCaa(name)
export const resolveCname = async (name: string) => source().resolveCname(name)
export const reverse = async (ip: string) => source().reverse(ip)

/** The system lookup has no cancel, so only the wait ends. */
export const lookup = async (name: string) => untilStopped(dns.lookup(name))
