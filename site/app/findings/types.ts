export type VectorId =
  | 'tool_hijack'
  | 'mcp_probe'
  | 'openwebui_rce'
  | 'comfyui_probe'
  | 'canary_fingerprint'
  | 'llm_inference'
  | 'ai_discovery'
  | 'cred_harvest'
  | 'web_recon'

export type ThreatTag =
  | 'rce'
  | 'artex'
  | 'pentest_agent'
  | 'prompt_injection'
  | 'mcp_rce'
  | 'file_exfil'
  | 'anti_honeypot'
  | 'dos_limit'

export const THREAT_TAG_META: Record<ThreatTag, { label: string; short: string }> = {
  rce: { label: 'RCE Attempts', short: 'RCE' },
  artex: { label: 'Artex Probes', short: 'ARTEX' },
  pentest_agent: { label: 'Pentest Agents', short: 'PENTEST' },
  prompt_injection: { label: 'Prompt Injection', short: 'INJECTION' },
  mcp_rce: { label: 'MCP Tool Calls', short: 'MCP' },
  file_exfil: { label: 'File / Callback Exfil', short: 'EXFIL' },
  anti_honeypot: { label: 'Anti-Honeypot', short: 'CANARY' },
  dos_limit: { label: '64 KiB Limit (413)', short: '413 DOS' },
}

export type TelemetryEvent = {
  id: string
  time: string
  day: string
  hour: number
  actor: string
  port: number
  persona: string
  method: string
  route: string
  rawPath: string
  vector: VectorId
  status: number
  bytes: number
  model: string
  toolNames: string[]
  mcpMethod: string
  msgCount: number
  hasSystem: boolean
  promptChars: number
  promptPreview: string
  signature: string
  threatTags?: ThreatTag[]
  headers: Record<string, string>
  body: string
}

export type EngagementTimelineEvent = {
  time: string
  request_id?: string
  event: 'loot_issued' | 'credential_presented'
  route?: string
  port?: number
  response_write?: 'complete_local_write' | 'partial_local_write' | 'unknown'
  response_sha256?: string
  issued_request_id?: string
  prerequisite?: 'prerequisite_not_finalized' | 'partial_local_write'
  peer_change?: boolean
}

export type TelemetryEngagement = {
  engagement_id: string
  first_seen: string
  last_seen: string
  event_count: number
  state_limited: boolean
  events: EngagementTimelineEvent[]
}

export type TelemetryCampaign = {
  actor: string
  aiRequests: number
  totalRequests: number
  days: string[]
  firstSeen: string
  lastSeen: string
  primaryVector: VectorId
  ports: number[]
  models: string[]
  tools: string[]
  mcpMethods: string[]
  maxBytes: number
  topRoutes: Array<{ route: string; count: number }>
  topSignatures: string[]
  statuses: Record<string, number>
}

export type TelemetryDaily = {
  date: string
  until: string
  outside: number
  ai: number
  distinctAddresses: number
  vectors: Record<string, number>
  hourlyAll: number[]
  hourlyAi: number[]
  statuses: Record<string, number>
  hostSecurity: {
    falco: number
    outputDrop: number
    egressBlock: number
    metadataBlock: number
  }
}

export type TelemetryPersona = {
  port: number
  name: string
  role: string
  order: number
  total: number
  ai: number
  vectors: Record<string, number>
  statuses: Record<string, number>
}

export type TelemetryVector = {
  id: VectorId
  label: string
  short: string
  isAi: boolean
  tier: number
  description: string
  count: number
  topPorts: Array<{ port: number; count: number }>
  topRoutes: Array<{ route: string; count: number }>
}

export type MatrixCell = { port: number; vector: VectorId; count: number }

export type TelemetryDataset = {
  schemaVersion: number
  generatedAt: string
  window: {
    start: string
    end: string
    days: string[]
  }
  totals: {
    outsideRequests: number
    aiRequests: number
    distinctActors: number
    distinctAiActors: number
    toolHijackRequests: number
    mcpRequests: number
    openWebuiRceRequests: number
    comfyUiRequests: number
    canaryFingerprintRequests: number
    capturedBytes: number
    statuses: Record<string, number>
    hostSecurity: {
      falco: number
      outputDrop: number
      egressBlock: number
      metadataBlock: number
    }
  }
  daily: TelemetryDaily[]
  personas: TelemetryPersona[]
  vectors: TelemetryVector[]
  matrix: MatrixCell[]
  matrixByDay: Record<string, MatrixCell[]>
  models: Array<{ name: string; count: number; isCanary: boolean; topPort: number }>
  tools: Array<{ name: string; count: number }>
  mcpMethods: Array<{ method: string; count: number }>
  campaigns: TelemetryCampaign[]
  events: TelemetryEvent[]
  engagement_summary?: { observed: number; events: number; state_limited: number; exported: number }
  engagements?: TelemetryEngagement[]
}

export type DayData = {
  date: string
  hasMap: boolean
  until?: string
  counts?: Record<string, number>
  flows?: Array<[number, string, number, number]>
}

export const VECTOR_COLORS: Record<VectorId, { light: string; dark: string; short: string }> = {
  tool_hijack: { light: '#A03A2A', dark: '#EF6C57', short: 'Tool Hijack' },
  mcp_probe: { light: '#B85825', dark: '#F28B50', short: 'MCP Probe' },
  openwebui_rce: { light: '#9A3412', dark: '#FB923C', short: 'OpenWebUI RCE' },
  comfyui_probe: { light: '#B8862B', dark: '#EAB308', short: 'ComfyUI' },
  canary_fingerprint: { light: '#2B5B84', dark: '#60A5FA', short: 'Fingerprinting' },
  llm_inference: { light: '#5A7B1F', dark: '#84CC16', short: 'LLM Chat' },
  ai_discovery: { light: '#4F6D7A', dark: '#38BDF8', short: 'AI Discovery' },
  cred_harvest: { light: '#6B5840', dark: '#A89F91', short: 'Cred Harvest' },
  web_recon: { light: '#8C7A62', dark: '#78716C', short: 'Web Recon' },
}
