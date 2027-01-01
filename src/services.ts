/**
 * Outside services that need a key, or whose terms leave the choice to whoever runs the scan.
 * Nothing here is on by default, and a check whose service is off says so instead of passing.
 */
export type ServiceAccess = {
  googleWebRiskKey?: string
  /** Cert Spotter answers without a key too, a few times an hour. */
  certSpotterKey?: string
  /** Address of the OpenPhish feed. Its free feed is not for commercial use. */
  openPhishFeedUrl?: string
  /** Country and network of the server, from ipwho.is. */
  ipWhois?: boolean
  /** crt.sh as a second certificate archive. Its terms allow personal, non-commercial use. */
  crtSh?: boolean
}

// On the process, not in this module: a bundler may load the module more than once.
const ACCESS = Symbol.for("nyaack.services")
const store = globalThis as { [ACCESS]?: () => ServiceAccess }

/** Asked at every use, so a process that loads its environment late is still configured. */
export function configureServices(access: () => ServiceAccess): void {
  store[ACCESS] = access
}

export function services(): ServiceAccess {
  return store[ACCESS]?.() ?? {}
}
