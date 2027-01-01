import type { AreaScore } from "./area-scores"
import type { DecisionTrace } from "./decision-trace"

export type CheckStatus = "pending" | "active" | "done" | "failed"
export type IssueSeverity = "ok" | "warning" | "critical"
export type CheckPriority = "high" | "medium" | "low"
export type RiskLevel = "SAFE" | "WARNING" | "CRITICAL"
export type ScanMode = "passive" | "hybrid" | "deep"

export type CheckCategory =
  | "DNS"
  | "SSL"
  | "Redirect"
  | "Security"
  | "Hosting"
  | "Content"
  | "Status"
  | "Flow"
  | "Score"

export interface ScanCheckDefinition {
  id: string
  category: CheckCategory
  name: string
  priority: CheckPriority
}

export interface ScanCheckDetails {
  error?: string
  errorCode?: string
  reason?: string
  signalType?: "technical_failure" | "suspicious_signal" | "confirmed_risk" | "informational"
  confidence?: "low" | "medium" | "high"
  evidence?: Array<Record<string, unknown>>
  provenance?: Array<{
    provider: string
    source: string
    checkedAt?: string
    cacheTtlSeconds?: number
  }>
  possibleCauses?: string[]
  suggestedActions?: string[]
  [key: string]: unknown
}

export interface ScanCheckResult extends ScanCheckDefinition {
  status: CheckStatus
  issueCount: number
  severity: IssueSeverity
  summary: string
  details?: ScanCheckDetails
}

export interface DomainInfo {
  registrar: string
  expires: string
  ip: string
  ssl: "Valid" | "Invalid" | "Expiring"
  platform: string
  platformConfidence: number | null
  managedLikelihood: "high" | "medium" | "low" | "unknown"
  managedSignals: string[]
  hostingProvider: string
  dnsProvider: string
  architecture: string
  serverSignature: string
  adProviders: string[]
  contentType?: string
}

export interface ScanResult {
  domain: string
  hostname?: string
  targetUrl?: string
  scanMode: ScanMode
  decisionTrace?: DecisionTrace
  checks: ScanCheckResult[]
  trustScore: number
  riskLevel: RiskLevel
  areaScores?: AreaScore[]
  scoreScale?: "area_min"
  runtimeSecurityStatus: "clear" | "investigate" | "critical"
  qualityPipelineStatus: "ci_governance_only"
  domainInfo: DomainInfo
  securityRecommendations: string[]
  totals: {
    totalIssues: number
    criticalIssues: number
    warningIssues: number
  }
}

/**
 * The browser a scan may open. `installed` is the Chrome or Edge of this computer,
 * `managed` the one Playwright downloaded.
 */
export type BrowserChoice =
  | { kind: "none" }
  | { kind: "installed" }
  | { kind: "path"; executablePath: string }
  | { kind: "managed" }

export interface ScanRuntimeContext {
  domain: string
  hostname?: string
  targetUrl?: string
  startedAt: number
  cache: Map<string, unknown>
  scanMode?: ScanMode
  /** Absent means none. */
  browser?: BrowserChoice
  includeWebRisk?: boolean
  includeCt?: boolean
  includeSitemap?: boolean
  onCheckStarted?: (id: string) => void
  onCheckFinished?: (result: ScanCheckResult) => void
  onCheckProgress?: (id: string, detail: string) => void
}

export interface ScanProgressEvent {
  type: "check_started" | "check_finished" | "check_progress" | "scan_completed" | "scan_failed"
  payload: Record<string, unknown>
}

export interface DnsSnapshot {
  ip: string[]
  ns: string[]
}

export type DnsFamily = "a" | "aaaa" | "ns"

/** `unread` lists what the resolver did not answer. An empty list that was answered is a fact. */
export type DnsReading = DnsSnapshot & { unread: DnsFamily[] }
