'use client'

import { Fragment, useEffect, useMemo, useRef, useState } from 'react'
import Link from 'next/link'
import { journeys } from './journeys'
import { actorDossiers } from './actors/actors'
import { ThreatLandscape3D } from './ThreatLandscape3D'
import {
  LEDGER_FACETS,
  LEDGER_FIELD_NAMES,
  hasToken,
  ledgerFacetValues,
  ledgerMatches,
  parseLedgerQuery,
  toggleToken,
} from './ledger-query'
import {
  THREAT_TAG_META,
  VECTOR_COLORS,
  type DayData,
  type TelemetryDataset,
  type TelemetryEvent,
  type ThreatTag,
  type VectorId,
} from './types'
import styles from './findings.module.css'

type Props = {
  days: DayData[]
  telemetry: TelemetryDataset
}

type ActiveTab = 'ledger' | 'dossiers' | 'vectors' | 'campaigns' | 'archive'

const TAB_TO_HASH: Record<ActiveTab, string> = {
  ledger: 'request-logs',
  dossiers: 'attack-dossiers',
  vectors: 'attack-taxonomy',
  campaigns: 'top-ai-actors',
  archive: 'peer-journeys',
}

const HASH_TO_TAB: Record<string, ActiveTab> = {
  'request-logs': 'ledger',
  ledger: 'ledger',
  logs: 'ledger',
  'attack-dossiers': 'dossiers',
  'actor-dossiers': 'dossiers',
  dossiers: 'dossiers',
  'attack-taxonomy': 'vectors',
  vectors: 'vectors',
  taxonomy: 'vectors',
  'top-ai-actors': 'campaigns',
  campaigns: 'campaigns',
  actors: 'campaigns',
  'engagement-timelines': 'ledger',
  engagements: 'ledger',
  'peer-journeys': 'archive',
  archive: 'archive',
  journeys: 'archive',
}

const VALID_VECTORS = new Set<string>(Object.keys(VECTOR_COLORS))
const VALID_THREATS = new Set<string>(Object.keys(THREAT_TAG_META))

function parseTabHash(hash: string): ActiveTab | null {
  const key = hash.replace(/^#/, '').trim().toLowerCase()
  return HASH_TO_TAB[key] ?? null
}

type StatePatch = {
  day?: string | null
  vector?: VectorId | 'all'
  threat?: 'none' | 'any' | ThreatTag
  port?: number | null
  actor?: string | null
  query?: string
  onlyWithBody?: boolean
  tab?: ActiveTab
  event?: TelemetryEvent | null
  expandedId?: string | null
}

function fmt(n: number): string {
  return n.toLocaleString('en-US')
}

function fmtShortDate(iso: string): string {
  const d = new Date(iso + 'T00:00:00Z')
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' })
}

function statusClass(code: number): string {
  if (code >= 200 && code < 300) return styles.s2
  if (code >= 400 && code < 500) return styles.s4
  if (code >= 500) return styles.s5
  return ''
}

export function FindingsViewer({ days, telemetry }: Props) {
  const [selectedDay, setSelectedDay] = useState<string | null>(null)
  const [activeVector, setActiveVector] = useState<VectorId | 'all'>('all')
  const [activeThreat, setActiveThreat] = useState<'none' | 'any' | ThreatTag>('none')
  const [activePort, setActivePort] = useState<number | null>(null)
  const [selectedEvent, setSelectedEvent] = useState<TelemetryEvent | null>(null)
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const [focusedActor, setFocusedActor] = useState<string | null>(null)
  const [activeTab, setActiveTab] = useState<ActiveTab>('ledger')
  const [onlyWithBody, setOnlyWithBody] = useState(true)
  const [query, setQuery] = useState('')
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const tabsRef = useRef<HTMLDivElement | null>(null)
  const validPorts = useMemo(() => new Set(telemetry.personas.map(p => p.port)), [telemetry.personas])
  const threads = useMemo(() => {
    const byId = new Map<string, TelemetryEvent[]>()
    for (const ev of telemetry.events) {
      if (!ev.engagement) continue
      const list = byId.get(ev.engagement.id)
      if (list) list.push(ev)
      else byId.set(ev.engagement.id, [ev])
    }
    return byId
  }, [telemetry.events])

  useEffect(() => {
    const sync = (scrollOnHash: boolean) => {
      const params = new URLSearchParams(window.location.search)
      const d = params.get('day')
      const v = params.get('vector')
      const t = params.get('threat')
      const p = params.get('port')
      const a = params.get('actor')?.trim() || null
      const q = params.get('q') ?? ''
      const b = params.get('body')
      const evId = params.get('event')
      const pn = p ? Number(p) : NaN
      const matchedEv = evId ? telemetry.events.find(e => e.id === evId) ?? null : null
      const hashTab = parseTabHash(window.location.hash)

      setSelectedDay(d && telemetry.window.days.includes(d) ? d : null)
      setActiveVector(v && VALID_VECTORS.has(v) ? (v as VectorId) : 'all')
      setActiveThreat(t === 'any' ? 'any' : t && VALID_THREATS.has(t) ? (t as ThreatTag) : 'none')
      setActivePort(Number.isInteger(pn) && validPorts.has(pn) ? pn : null)
      setFocusedActor(a)
      setQuery(q)
      setOnlyWithBody(b !== 'all' && b !== '0')
      setSelectedEvent(matchedEv)
      setExpandedId(matchedEv ? matchedEv.id : null)
      setActiveTab(hashTab ?? 'ledger')

      if (scrollOnHash && hashTab !== null) {
        requestAnimationFrame(() => tabsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }))
      }
    }
    const onPopState = () => sync(false)
    const onHashChange = () => sync(true)
    sync(true)
    window.addEventListener('popstate', onPopState)
    window.addEventListener('hashchange', onHashChange)
    return () => {
      window.removeEventListener('popstate', onPopState)
      window.removeEventListener('hashchange', onHashChange)
    }
  }, [telemetry.window.days, telemetry.events, validPorts])

  const applyState = (patch: StatePatch, historyMode: 'push' | 'replace' = 'push') => {
    const nextDay = patch.day !== undefined ? patch.day : selectedDay
    const nextVector = patch.vector !== undefined ? patch.vector : activeVector
    const nextThreat = patch.threat !== undefined ? patch.threat : activeThreat
    const nextPort = patch.port !== undefined ? patch.port : activePort
    const nextActor = patch.actor !== undefined ? patch.actor : focusedActor
    const nextQuery = patch.query !== undefined ? patch.query : query
    const nextOnlyWithBody = patch.onlyWithBody !== undefined ? patch.onlyWithBody : onlyWithBody
    const nextTab = patch.tab !== undefined ? patch.tab : activeTab
    const nextEvent = patch.event !== undefined ? patch.event : selectedEvent
    const nextExpandedId = patch.expandedId !== undefined ? patch.expandedId : expandedId

    if (patch.day !== undefined) setSelectedDay(nextDay)
    if (patch.vector !== undefined) setActiveVector(nextVector)
    if (patch.threat !== undefined) setActiveThreat(nextThreat)
    if (patch.port !== undefined) setActivePort(nextPort)
    if (patch.actor !== undefined) setFocusedActor(nextActor)
    if (patch.query !== undefined) setQuery(nextQuery)
    if (patch.onlyWithBody !== undefined) setOnlyWithBody(nextOnlyWithBody)
    if (patch.tab !== undefined) setActiveTab(nextTab)
    if (patch.event !== undefined) setSelectedEvent(nextEvent)
    if (patch.expandedId !== undefined) setExpandedId(nextExpandedId)

    if (typeof window === 'undefined') return
    const url = new URL(window.location.href)
    const setOrDelete = (k: string, v: string | null) => {
      if (v) url.searchParams.set(k, v)
      else url.searchParams.delete(k)
    }
    setOrDelete('day', nextDay)
    setOrDelete('vector', nextVector !== 'all' ? nextVector : null)
    setOrDelete('threat', nextThreat !== 'none' ? nextThreat : null)
    setOrDelete('port', nextPort !== null ? String(nextPort) : null)
    setOrDelete('actor', nextActor)
    setOrDelete('q', nextQuery.trim() ? nextQuery : null)
    setOrDelete('body', nextOnlyWithBody ? null : 'all')
    setOrDelete('event', nextEvent ? nextEvent.id : null)
    url.hash = '#' + TAB_TO_HASH[nextTab]

    if (url.href !== window.location.href) {
      window.history[historyMode === 'replace' ? 'replaceState' : 'pushState'](null, '', url)
    }
  }

  const pickDay = (day: string | null) => {
    applyState({ day, event: null, expandedId: null })
  }

  const clearFilters = () => {
    applyState({ vector: 'all', threat: 'none', port: null, actor: null, event: null, expandedId: null, query: '' })
  }

  const hasFilters =
    activeVector !== 'all' || activeThreat !== 'none' || activePort !== null || focusedActor !== null || query.trim() !== ''

  // Active 3D cityscape matrix synced to selectedDay!
  const activeMatrix = useMemo(() => {
    if (selectedDay && telemetry.matrixByDay?.[selectedDay]) {
      return telemetry.matrixByDay[selectedDay]
    }
    return telemetry.matrix
  }, [selectedDay, telemetry.matrix, telemetry.matrixByDay])

  // Events that pass every pill filter; the search box narrows them further.
  const baseEvents = useMemo(
    () =>
      telemetry.events.filter(ev => {
        if (selectedDay && ev.day !== selectedDay) return false
        if (activeVector !== 'all' && ev.vector !== activeVector) return false
        if (activeThreat === 'any' && (!ev.threatTags || ev.threatTags.length === 0)) return false
        if (activeThreat !== 'none' && activeThreat !== 'any' && !ev.threatTags?.includes(activeThreat)) return false
        if (activePort !== null && ev.port !== activePort) return false
        if (focusedActor && ev.actor !== focusedActor) return false
        if (onlyWithBody && !ev.body && ev.status !== 413 && !ev.engagement && (!ev.threatTags || ev.threatTags.length === 0)) return false
        return true
      }),
    [telemetry.events, selectedDay, activeVector, activeThreat, activePort, focusedActor, onlyWithBody],
  )
  const queryTokens = useMemo(() => parseLedgerQuery(query), [query])
  // Drives BOTH the 3D scatter and Request Logs & Raw Payloads.
  const filteredEvents = useMemo(
    () => (queryTokens.length === 0 ? baseEvents : baseEvents.filter(ev => ledgerMatches(ev, queryTokens))),
    [baseEvents, queryTokens],
  )
  const facets = useMemo(
    () =>
      LEDGER_FACETS.map(([field, label]) => {
        const counts = new Map<string, number>()
        for (const ev of baseEvents) {
          if (!ledgerMatches(ev, queryTokens, field)) continue
          for (const v of ledgerFacetValues(ev, field)) counts.set(v, (counts.get(v) ?? 0) + 1)
        }
        const values = [...counts].sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0]))
        return { field, label, values: values.slice(0, 10), more: Math.max(0, values.length - 10) }
      }).filter(f => f.values.length > 0),
    [baseEvents, queryTokens],
  )

  const threatCounts = useMemo(() => {
    const counts: Record<string, number> = { any: 0 }
    for (const ev of telemetry.events) {
      if (selectedDay && ev.day !== selectedDay) continue
      const tags = ev.threatTags ?? []
      if (tags.length > 0) {
        counts.any += 1
        for (const t of tags) counts[t] = (counts[t] ?? 0) + 1
      }
    }
    return counts
  }, [telemetry.events, selectedDay])

  // Per-day or all-day vector counts for the filter bar
  const vectorCountsForSelection = useMemo(() => {
    if (!selectedDay) {
      return Object.fromEntries(telemetry.vectors.map(v => [v.id, v.count])) as Record<string, number>
    }
    const d = telemetry.daily.find(x => x.date === selectedDay)
    return d?.vectors ?? {}
  }, [selectedDay, telemetry.daily, telemetry.vectors])

  const kpis = useMemo(() => {
    if (!selectedDay) {
      return {
        outside: telemetry.totals.outsideRequests,
        ai: telemetry.totals.aiRequests,
        actors: telemetry.totals.distinctActors,
        aiActors: telemetry.totals.distinctAiActors,
        toolHijack: telemetry.totals.toolHijackRequests,
        rceAndMcp: telemetry.totals.openWebuiRceRequests + telemetry.totals.mcpRequests,
        fingerprint: telemetry.totals.canaryFingerprintRequests,
        egressBlocks: telemetry.totals.hostSecurity.egressBlock,
        falco: telemetry.totals.hostSecurity.falco,
      }
    }
    const d = telemetry.daily.find(x => x.date === selectedDay)
    return {
      outside: d?.outside ?? 0,
      ai: d?.ai ?? 0,
      actors: d?.distinctAddresses ?? 0,
      aiActors: null as number | null,
      toolHijack: d?.vectors?.tool_hijack ?? 0,
      rceAndMcp: (d?.vectors?.openwebui_rce ?? 0) + (d?.vectors?.mcp_probe ?? 0),
      fingerprint: d?.vectors?.canary_fingerprint ?? 0,
      egressBlocks: d?.hostSecurity?.egressBlock ?? 0,
      falco: d?.hostSecurity?.falco ?? 0,
    }
  }, [selectedDay, telemetry])

  const highlights = useMemo(() => {
    const pool = selectedDay ? telemetry.events.filter(e => e.day === selectedDay) : telemetry.events
    const findFirst = (pred: (e: TelemetryEvent) => boolean) => pool.find(pred) ?? telemetry.events.find(pred)
    return [
      {
        label: 'TOOL-CALLING HIJACK',
        desc: 'Claude/Gemini messages invoking inspect_file(README.md)',
        event: findFirst(e => e.toolNames.includes('inspect_file')),
      },
      {
        label: 'AUTONOMOUS AGENT TOOLCHAIN',
        desc: 'Full coding/red-team agent tools (Bash, Read, Write, Skill)',
        event: findFirst(e => e.toolNames.some(t => ['Bash', 'Read', 'execute_command'].includes(t))),
      },
      {
        label: 'MCP PROTOCOL HANDSHAKE',
        desc: 'JSON-RPC tools/call & tools/list probes on /mcp',
        event: findFirst(e => e.vector === 'mcp_probe' && e.mcpMethod !== ''),
      },
      {
        label: 'OPEN WEBUI TOOL RCE',
        desc: 'Automated signup → /api/v1/tools/create payload',
        event: findFirst(e => e.vector === 'openwebui_rce' && e.body !== ''),
      },
      {
        label: 'ANTI-HONEYPOT CANARY',
        desc: 'Probing nonexistent-canary-998877 & arithmetic traps',
        event: findFirst(e => e.model.includes('canary') || e.vector === 'canary_fingerprint'),
      },
    ].filter(h => h.event)
  }, [selectedDay, telemetry.events])

  const filteredCampaigns = useMemo(() => {
    const q = query.trim().toLowerCase()
    return telemetry.campaigns.filter(c => {
      if (selectedDay && !c.days.includes(selectedDay)) return false
      if (activeVector !== 'all' && c.primaryVector !== activeVector) return false
      if (activePort !== null && !c.ports.includes(activePort)) return false
      if (q) {
        const hay = `${c.actor} ${c.models.join(' ')} ${c.tools.join(' ')} ${c.mcpMethods.join(' ')} ${c.topSignatures.join(' ')}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
  }, [telemetry.campaigns, selectedDay, activeVector, activePort, query])

  const aiVectors = useMemo(() => telemetry.vectors.filter(v => v.isAi), [telemetry.vectors])
  const maxDailyOutside = Math.max(1, ...telemetry.daily.map(d => d.outside))

  const copyPayload = async (ev: TelemetryEvent) => {
    const text = [
      `${ev.method} ${ev.rawPath} HTTP/1.1`,
      ...Object.entries(ev.headers).map(([k, v]) => `${k}: ${v}`),
      '',
      ev.body || '(empty body)',
    ].join('\n')
    try {
      await navigator.clipboard.writeText(text)
      setCopiedId(ev.id)
      setTimeout(() => setCopiedId(null), 1500)
    } catch {
      // ignore clipboard denial
    }
  }

  const downloadFilteredJsonl = () => {
    const lines = filteredEvents.map(ev => JSON.stringify(ev)).join('\n') + '\n'
    const blob = new Blob([lines], { type: 'application/x-ndjson' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `attackbox-logs-${selectedDay ?? 'all-days'}${activePort ? `-port${activePort}` : ''}${activeVector !== 'all' ? `-${activeVector}` : ''}.jsonl`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className={styles.container}>
      <div className={styles.inner}>
        {/* Header */}
        <header className={styles.header}>
          <div>
            <p className={styles.eyebrow}>
              ATTACKBOX HONEYPOT ARCHIVE · {telemetry.window.days[0]} → {telemetry.window.days[telemetry.window.days.length - 1]} UTC
            </p>
            <h1 className={styles.title}>AI Threat Findings &amp; 3D Explorer</h1>
            <p className={styles.subtitle}>
              Real traffic captured across ten public AI API decoys. Pick a day or click any building in the 3D
              cityscape to filter the actual HTTP requests, headers, and JSON payloads below.
            </p>
          </div>

          <div className={styles.segment} role="group" aria-label="UTC Day filter">
            <button type="button" aria-pressed={selectedDay === null} onClick={() => pickDay(null)}>
              All Days ({telemetry.window.days.length})
            </button>
            {telemetry.window.days.map(d => (
              <button key={d} type="button" aria-pressed={selectedDay === d} onClick={() => pickDay(d)}>
                {fmtShortDate(d)}
              </button>
            ))}
          </div>
        </header>

        {/* KPI Ledger Strip */}
        <section className={styles.kpiGrid} aria-label="Key telemetry totals">
          <div className={styles.kpiCell}>
            <div className={styles.kpiLabel}>Outside Requests</div>
            <div className={styles.kpiValue}>{fmt(kpis.outside)}</div>
            <div className={styles.kpiSub}>{fmt(kpis.actors)} distinct peers</div>
          </div>
          <div className={styles.kpiCell}>
            <div className={styles.kpiLabel}>AI-Targeted</div>
            <div className={`${styles.kpiValue} ${styles.kpiAccent}`}>{fmt(kpis.ai)}</div>
            <div className={styles.kpiSub}>
              {kpis.aiActors !== null
                ? `${fmt(kpis.aiActors)} AI-probing actors`
                : `${Math.round((kpis.ai / Math.max(1, kpis.outside)) * 100)}% of ${selectedDay}`}
            </div>
          </div>
          <div className={styles.kpiCell}>
            <div className={styles.kpiLabel}>Tool-Call Hijack</div>
            <div className={styles.kpiValue}>{fmt(kpis.toolHijack)}</div>
            <div className={styles.kpiSub}>inspect_file, Bash, exec</div>
          </div>
          <div className={styles.kpiCell}>
            <div className={styles.kpiLabel}>WebUI RCE + MCP</div>
            <div className={styles.kpiValue}>{fmt(kpis.rceAndMcp)}</div>
            <div className={styles.kpiSub}>tools/create + JSON-RPC</div>
          </div>
          <div className={styles.kpiCell}>
            <div className={styles.kpiLabel}>Canary &amp; Probes</div>
            <div className={styles.kpiValue}>{fmt(kpis.fingerprint)}</div>
            <div className={styles.kpiSub}>anti-honeypot &amp; math traps</div>
          </div>
          <div className={styles.kpiCell}>
            <div className={styles.kpiLabel}>Egress Blocks</div>
            <div className={styles.kpiValue}>{fmt(kpis.egressBlocks)}</div>
            <div className={styles.kpiSub}>{fmt(kpis.falco)} Falco · 0 execs</div>
          </div>
        </section>

        {/* Cross-Filter Strip */}
        <div className={styles.filterBar} role="region" aria-label="Attack vector filters">
          <span className={styles.filterLabel}>Vector:</span>
          <button
            type="button"
            className={styles.pill}
            aria-pressed={activeVector === 'all'}
            onClick={() => applyState({ vector: 'all' })}
          >
            All AI ({fmt(kpis.ai)})
          </button>
          {aiVectors.map(v => (
            <button
              key={v.id}
              type="button"
              className={styles.pill}
              aria-pressed={activeVector === v.id}
              onClick={() => applyState({ vector: activeVector === v.id ? 'all' : v.id })}
            >
              <span className={styles.swatch} style={{ background: VECTOR_COLORS[v.id].light }} />
              {v.short} ({fmt(vectorCountsForSelection[v.id] ?? 0)})
            </button>
          ))}
          {activePort !== null && (
            <span className={styles.chip} style={{ borderColor: 'var(--accent)', color: 'var(--accent)' }}>
              Port :{activePort}
            </span>
          )}
          {focusedActor && (
            <span className={styles.chip} style={{ borderColor: 'var(--accent)', color: 'var(--accent)' }}>
              {focusedActor}
            </span>
          )}
          {hasFilters && (
            <button type="button" className={styles.clearBtn} onClick={clearFilters}>
              Reset Filters
            </button>
          )}
        </div>

        {/* Most Malicious / High-Signal Attack Filter Strip */}
        <div className={styles.threatBar} role="region" aria-label="Most malicious attack filters">
          <span className={styles.filterLabel} style={{ color: 'var(--bad)' }}>
            Malicious Filter:
          </span>
          <button
            type="button"
            className={styles.threatPill}
            aria-pressed={activeThreat === 'any'}
            onClick={() =>
              applyState({
                threat: activeThreat === 'any' ? 'none' : 'any',
                tab: 'ledger',
              })
            }
          >
            All High-Signal ({fmt(threatCounts.any ?? 0)})
          </button>
          {(Object.keys(THREAT_TAG_META) as ThreatTag[]).map(tag => (
            <button
              key={tag}
              type="button"
              className={styles.threatPill}
              aria-pressed={activeThreat === tag}
              onClick={() =>
                applyState({
                  threat: activeThreat === tag ? 'none' : tag,
                  tab: 'ledger',
                })
              }
            >
              {THREAT_TAG_META[tag].label} ({fmt(threatCounts[tag] ?? 0)})
            </button>
          ))}
        </div>

        {/* Hero 3D Cityscape + Live Payload Inspector */}
        <section className={styles.heroGrid} aria-label="Interactive 3D threat explorer">
          <ThreatLandscape3D
            events={filteredEvents}
            personas={telemetry.personas}
            vectors={telemetry.vectors}
            matrix={activeMatrix}
            days={telemetry.window.days}
            selectedDay={selectedDay}
            selectedEventId={selectedEvent?.id ?? null}
            selectedActor={focusedActor}
            activeVector={activeVector}
            activePort={activePort}
            onSelectEvent={ev => {
              applyState({ event: ev, ...(ev ? { expandedId: ev.id } : {}) })
            }}
            onSelectPortVector={(port, vec) => {
              const nextPort = activePort === port && activeVector === vec ? null : port
              const nextVec = activePort === port && activeVector === vec ? 'all' : vec
              const match = telemetry.events.find(
                e =>
                  (!selectedDay || e.day === selectedDay) &&
                  (nextPort === null || e.port === nextPort) &&
                  (nextVec === 'all' || e.vector === nextVec),
              )
              applyState({
                port: nextPort,
                vector: nextVec,
                tab: 'ledger',
                ...(match ? { event: match, expandedId: match.id } : {}),
              })
            }}
          />

          <aside className={styles.inspector} aria-label="Raw request payload inspector">
            <div className={styles.inspectorHead}>
              <h2 className={styles.inspectorTitle}>
                {selectedEvent ? `Payload · ${selectedEvent.id}` : 'Featured Captured Payloads'}
              </h2>
              {selectedEvent && (
                <button
                  type="button"
                  className={styles.linkBtn}
                  onClick={() => applyState({ event: null, actor: null })}
                >
                  Close
                </button>
              )}
            </div>

            <div className={styles.inspectorBody}>
              {selectedEvent ? (
                <>
                  <div className={styles.sigBox}>
                    <strong>{VECTOR_COLORS[selectedEvent.vector].short.toUpperCase()}</strong>
                    <div style={{ marginTop: 3 }}>
                      {selectedEvent.method} {selectedEvent.rawPath} →{' '}
                      <span className={statusClass(selectedEvent.status)}>{selectedEvent.status}</span>
                    </div>
                  </div>

                  <dl className={styles.kvList}>
                    <dt>Timestamp</dt>
                    <dd>{selectedEvent.time.replace('T', ' ').replace('Z', ' UTC')}</dd>
                    <dt>Actor</dt>
                    <dd>
                      {selectedEvent.actor}{' '}
                      <button
                        type="button"
                        className={styles.linkBtn}
                        onClick={() =>
                          applyState({
                            actor: focusedActor === selectedEvent.actor ? null : selectedEvent.actor,
                          })
                        }
                      >
                        {focusedActor === selectedEvent.actor ? '[clear]' : '[filter actor]'}
                      </button>
                    </dd>
                    <dt>Decoy</dt>
                    <dd>
                      :{selectedEvent.port} · {selectedEvent.persona}
                    </dd>
                    {selectedEvent.model && (
                      <>
                        <dt>Model</dt>
                        <dd>{selectedEvent.model}</dd>
                      </>
                    )}
                    {selectedEvent.toolNames.length > 0 && (
                      <>
                        <dt>Tools</dt>
                        <dd style={{ color: 'var(--bad)' }}>{selectedEvent.toolNames.join(', ')}</dd>
                      </>
                    )}
                    {selectedEvent.mcpMethod && (
                      <>
                        <dt>MCP RPC</dt>
                        <dd>{selectedEvent.mcpMethod}</dd>
                      </>
                    )}
                    <dt>Size</dt>
                    <dd>{fmt(selectedEvent.bytes)} bytes</dd>
                  </dl>

                  <div className={styles.payloadLabel}>
                    <span>Raw HTTP Headers &amp; JSON Body (IP/Auth Scrubbed)</span>
                    <button type="button" className={styles.linkBtn} onClick={() => copyPayload(selectedEvent)}>
                      {copiedId === selectedEvent.id ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre className={styles.payloadPre}>
                    {[
                      `${selectedEvent.method} ${selectedEvent.rawPath} HTTP/1.1`,
                      ...Object.entries(selectedEvent.headers).map(([k, v]) => `${k}: ${v}`),
                      '',
                      selectedEvent.body ||
                        (selectedEvent.status === 413
                          ? '(Body rejected at 64 KiB gateway limit — not retained)'
                          : '(No request body)'),
                    ].join('\n')}
                  </pre>
                </>
              ) : (
                <>
                  <p style={{ margin: 0, fontSize: 12.5, color: 'var(--muted)' }}>
                    Click any 3D building or any row in the Request Logs below to inspect the full HTTP headers and JSON
                    payload — or jump to a captured attack:
                  </p>
                  {highlights.map(h => (
                    <button
                      key={h.label}
                      type="button"
                      className={styles.highlightBtn}
                      onClick={() => {
                        if (!h.event) return
                        applyState({ event: h.event, expandedId: h.event.id, tab: 'ledger' })
                      }}
                    >
                      <div className={styles.highlightTop}>
                        <span>{h.label}</span>
                        <span>→</span>
                      </div>
                      <div className={styles.highlightText}>{h.desc}</div>
                    </button>
                  ))}
                </>
              )}
            </div>
          </aside>
        </section>

        {/* Consolidated Workspace Tabs */}
        <div
          ref={tabsRef}
          id={TAB_TO_HASH[activeTab]}
          className={styles.tabs}
          role="tablist"
          aria-label="Findings views"
        >
          <button
            type="button"
            role="tab"
            className={styles.tabBtn}
            aria-selected={activeTab === 'ledger'}
            onClick={() => applyState({ tab: 'ledger' })}
          >
            Request Logs &amp; Raw Payloads ({fmt(filteredEvents.length)})
          </button>
          <button
            type="button"
            role="tab"
            className={styles.tabBtn}
            aria-selected={activeTab === 'dossiers'}
            onClick={() => applyState({ tab: 'dossiers' })}
          >
            Actor Dossiers ({actorDossiers.length})
          </button>
          <button
            type="button"
            role="tab"
            className={styles.tabBtn}
            aria-selected={activeTab === 'vectors'}
            onClick={() => applyState({ tab: 'vectors' })}
          >
            Attack Taxonomy &amp; Models
          </button>
          <button
            type="button"
            role="tab"
            className={styles.tabBtn}
            aria-selected={activeTab === 'campaigns'}
            onClick={() => applyState({ tab: 'campaigns' })}
          >
            Top 20 AI Actors ({filteredCampaigns.length})
          </button>
          <button
            type="button"
            role="tab"
            className={styles.tabBtn}
            aria-selected={activeTab === 'archive'}
            onClick={() => applyState({ tab: 'archive' })}
          >
            Peer Journeys &amp; Daily Archive
          </button>
        </div>

        {/* TAB 1 (DEFAULT): Filterable Request Logs & Raw Payloads */}
        {activeTab === 'ledger' && (
          <div className={styles.tabPanel}>
            <div className={styles.searchRow}>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
                <input
                  type="search"
                  className={styles.searchInput}
                  placeholder="Search prompts, bodies, paths… or field:value  e.g. engagement.event:credential_presented -status:404"
                  value={query}
                  onChange={e => applyState({ query: e.target.value }, 'replace')}
                  aria-label="Search captured request logs and payloads"
                  spellCheck={false}
                />
                <select
                  className={styles.selectInput}
                  value={activePort ?? ''}
                  onChange={e => applyState({ port: e.target.value ? Number(e.target.value) : null })}
                  aria-label="Filter by port"
                >
                  <option value="">All Ports</option>
                  {telemetry.personas.map(p => (
                    <option key={p.port} value={p.port}>
                      :{p.port} {p.name}
                    </option>
                  ))}
                </select>
                <label className={styles.toggleLabel}>
                  <input
                    type="checkbox"
                    checked={onlyWithBody}
                    onChange={e => applyState({ onlyWithBody: e.target.checked })}
                  />
                  Only requests with JSON payload ({fmt(telemetry.events.filter(e => e.body || e.status === 413 || e.engagement).length)})
                </label>
              </div>
              <button type="button" className={styles.ctrlBtn} onClick={downloadFilteredJsonl}>
                Download Filtered .jsonl ({fmt(filteredEvents.length)}) ↓
              </button>
            </div>

            <details className={styles.eqHelp}>
              <summary>Search syntax and fields</summary>
              <p>
                Words match prompts, bodies, paths, models, tools, and actors. Use <code>field:value</code> to filter
                on a field, <code>-field:value</code> or <code>-word</code> to exclude, and quotes for a phrase. The
                same field twice means OR; different fields mean AND. Fields: {LEDGER_FIELD_NAMES.join(' · ')}.
              </p>
              <p>
                <code>engagement.*</code> fields come from synthetic loot linkage.{' '}
                {fmt(telemetry.engagement_summary?.observed ?? 0)} outside engagements,{' '}
                {fmt(telemetry.engagement_summary?.state_limited ?? 0)} state-limited.{' '}
                <code>complete_local_write</code> means the local writer accepted all offered bytes and started hashing
                before the first write call. It does not prove client receipt, reading, or SDK execution.{' '}
                <code>state_limited</code> means local evidence was incomplete; it never means abandonment.
              </p>
            </details>
            {facets.length > 0 && (
              <div className={styles.eqFacets} role="group" aria-label="Field filters">
                {facets.map(f => (
                  <div key={f.field} className={styles.eqFacetRow}>
                    <span className={styles.filterLabel}>{f.label}</span>
                    {f.values.map(([value, n]) => (
                      <button
                        key={value}
                        type="button"
                        className={styles.pill}
                        aria-pressed={hasToken(query, `${f.field}:${value}`)}
                        onClick={() => applyState({ query: toggleToken(query, `${f.field}:${value}`) }, 'replace')}
                      >
                        {value} <span className={styles.eqCount}>{fmt(n)}</span>
                      </button>
                    ))}
                    {f.more > 0 && <span className={styles.eqCount}>+{f.more} more: search it</span>}
                  </div>
                ))}
              </div>
            )}

            <div className={styles.tableWrap}>
              <table>
                <thead>
                  <tr>
                    <th>UTC Time</th>
                    <th>Actor</th>
                    <th>Port / Persona</th>
                    <th>Vector</th>
                    <th>Method &amp; Path</th>
                    <th className={styles.num}>Status</th>
                    <th>Prompt / Payload Preview (click row to expand full JSON)</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredEvents.slice(0, 250).map(ev => {
                    const isOpen = expandedId === ev.id
                    return (
                      <Fragment key={ev.id}>
                        <tr
                          className={selectedEvent?.id === ev.id ? styles.rowSelected : ''}
                          style={{ cursor: 'pointer' }}
                          onClick={() => {
                            applyState({ event: ev, expandedId: isOpen ? null : ev.id })
                          }}
                        >
                          <td className={styles.mono} style={{ whiteSpace: 'nowrap' }}>
                            {isOpen ? '▼ ' : '▶ '}
                            {ev.time.slice(5, 19).replace('T', ' ')}
                          </td>
                          <td className={styles.mono}>{ev.actor}</td>
                          <td className={styles.mono} style={{ whiteSpace: 'nowrap' }}>
                            :{ev.port} {ev.persona}
                          </td>
                          <td className={styles.mono}>{VECTOR_COLORS[ev.vector].short}</td>
                          <td className={styles.mono} style={{ maxWidth: 220, overflowWrap: 'anywhere' }}>
                            {ev.method} {ev.rawPath}
                          </td>
                          <td className={`${styles.num} ${statusClass(ev.status)}`}>{ev.status}</td>
                          <td style={{ maxWidth: 360, fontSize: 12 }}>
                            {(ev.threatTags ?? []).map(tag => (
                              <span key={tag} className={styles.threatBadge}>
                                {THREAT_TAG_META[tag]?.short ?? tag.toUpperCase()}
                              </span>
                            ))}
                            {ev.engagement && (
                              <span className={styles.threatBadge} title={ev.engagement.event}>
                                {ev.engagement.event === 'loot_issued' ? 'LOOT' : 'CRED'}
                              </span>
                            )}
                            {ev.toolNames.length > 0 && (
                              <span className={styles.mono} style={{ color: 'var(--bad)', marginRight: 6 }}>
                                [{ev.toolNames.slice(0, 3).join(', ')}]
                              </span>
                            )}
                            {ev.mcpMethod && (
                              <span className={styles.mono} style={{ color: 'var(--accent)', marginRight: 6 }}>
                                MCP:{ev.mcpMethod}
                              </span>
                            )}
                            {ev.model && (
                              <span className={styles.mono} style={{ fontWeight: 700, marginRight: 6 }}>
                                {ev.model}
                              </span>
                            )}
                            <span style={{ color: 'var(--muted)' }}>
                              {ev.promptPreview
                                ? ev.promptPreview.slice(0, 110) + (ev.promptPreview.length > 110 ? '…' : '')
                                : ev.signature}
                            </span>
                          </td>
                        </tr>
                        {isOpen && (
                          <tr className={styles.inlinePayloadRow}>
                            <td colSpan={7}>
                              <div className={styles.payloadLabel}>
                                <span>
                                  {ev.id} · {ev.actor} · {ev.time} · {fmt(ev.bytes)} bytes
                                </span>
                                <button
                                  type="button"
                                  className={styles.linkBtn}
                                  onClick={e => {
                                    e.stopPropagation()
                                    copyPayload(ev)
                                  }}
                                >
                                  {copiedId === ev.id ? 'Copied' : 'Copy HTTP + JSON'}
                                </button>
                              </div>
                              {ev.engagement && (
                                <div className={styles.engagementPanel}>
                                  <div className={styles.payloadLabel}>
                                    <span>Engagement</span>
                                    <button
                                      type="button"
                                      className={styles.linkBtn}
                                      onClick={e => {
                                        e.stopPropagation()
                                        applyState({ query: toggleToken(query, `engagement:${ev.engagement!.id}`) }, 'replace')
                                      }}
                                    >
                                      {hasToken(query, `engagement:${ev.engagement.id}`) ? '[clear]' : '[show only this engagement]'}
                                    </button>
                                  </div>
                                  <dl className={styles.engagementFields}>
                                    {(
                                      [
                                        ['id', ev.engagement.id],
                                        ['event', ev.engagement.event],
                                        ['state limited', String(ev.engagement.state_limited)],
                                        ['local write', ev.engagement.response_write],
                                        ['response sha256', ev.engagement.response_sha256],
                                        ['request id', ev.engagement.request_id],
                                        ['issued request id', ev.engagement.issued_request_id],
                                        ['prerequisite', ev.engagement.prerequisite],
                                        [
                                          'peer change',
                                          ev.engagement.peer_change === undefined ? undefined : String(ev.engagement.peer_change),
                                        ],
                                      ] as [string, string | undefined][]
                                    )
                                      .filter(([, v]) => v !== undefined)
                                      .map(([k, v]) => (
                                        <Fragment key={k}>
                                          <dt>{k}</dt>
                                          <dd className={styles.mono}>{v}</dd>
                                        </Fragment>
                                      ))}
                                  </dl>
                                  <div className={styles.payloadLabel}>
                                    <span>Thread ({fmt(threads.get(ev.engagement.id)?.length ?? 0)} events, oldest first)</span>
                                  </div>
                                  <ol className={styles.engagementThread}>
                                    {(threads.get(ev.engagement.id) ?? []).map(t => (
                                      <li key={t.id}>
                                        <button
                                          type="button"
                                          className={styles.linkBtn}
                                          aria-current={t.id === ev.id}
                                          onClick={e => {
                                            e.stopPropagation()
                                            applyState({
                                              query: `engagement:${ev.engagement!.id}`,
                                              vector: 'all',
                                              threat: 'none',
                                              port: null,
                                              actor: null,
                                              day: null,
                                              event: t,
                                              expandedId: t.id,
                                            })
                                          }}
                                        >
                                          {t.id} · {t.time.slice(0, 19).replace('T', ' ')}Z · {t.engagement?.event} · :{t.port}{' '}
                                          {t.rawPath}
                                        </button>
                                      </li>
                                    ))}
                                  </ol>
                                </div>
                              )}
                              <pre className={styles.payloadPre}>
                                {[
                                  `${ev.method} ${ev.rawPath} HTTP/1.1`,
                                  ...Object.entries(ev.headers).map(([k, v]) => `${k}: ${v}`),
                                  '',
                                  ev.body ||
                                    (ev.status === 413
                                      ? '(Body rejected at 64 KiB gateway limit — not retained)'
                                      : '(No request body)'),
                                ].join('\n')}
                              </pre>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    )
                  })}
                  {filteredEvents.length === 0 && (
                    <tr>
                      <td colSpan={7} style={{ padding: 20, textAlign: 'center', color: 'var(--muted)' }}>
                        No captured events match the current Day / Port / Vector / Search filter.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* TAB: Individual Threat Actor Dossiers */}
        {activeTab === 'dossiers' && (
          <div className={styles.tabPanel}>
            <p className={styles.subtitle} style={{ marginTop: 0, marginBottom: 14 }}>
              Beginning-to-end educational dossiers for ten distinct public threat actors (internal, loopback, and
              operator-test traffic excluded). Open any dossier for full timelines, Mermaid attack flows, payload
              walkthroughs, and defensive takeaways.
            </p>
            <div className={styles.journeyGrid}>
              {actorDossiers.map(d => (
                <div key={d.slug} className={styles.journeyCard}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                    <span className={styles.threatBadge}>{d.threatClass}</span>
                    <span className={styles.mono} style={{ fontSize: 11, color: 'var(--muted)' }}>
                      {d.days} · {fmt(d.requests)} reqs · {d.ports}
                    </span>
                  </div>
                  <h3>
                    <Link href={`/findings/actors/${d.slug}/`} className={styles.linkBtn}>
                      {d.nickname} · {d.archetype} →
                    </Link>
                  </h3>
                  <p style={{ marginTop: 6 }}>{d.summary}</p>
                  <div className={styles.mono} style={{ fontSize: 11, color: 'var(--dim)', marginTop: 8 }}>
                    Anonymized ID: {d.actorId}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* TAB 2: Attack Taxonomy, Velocity, Models & Tools */}
        {activeTab === 'vectors' && (
          <div className={styles.tabPanel}>
            <div className={styles.vectorGrid}>
              {telemetry.vectors.map(v => (
                <div key={v.id} className={styles.vectorCard}>
                  <div className={styles.vectorCardHead}>
                    <span className={styles.vectorName}>
                      <span className={styles.swatch} style={{ background: VECTOR_COLORS[v.id].light }} />
                      {v.label}
                    </span>
                    <span className={styles.vectorCount}>{fmt(vectorCountsForSelection[v.id] ?? 0)}</span>
                  </div>
                  <p className={styles.vectorDesc}>{v.description}</p>
                  <div className={styles.chipRow}>
                    {v.topRoutes.slice(0, 3).map(r => (
                      <span key={r.route} className={styles.chip}>
                        {r.route} ({fmt(r.count)})
                      </span>
                    ))}
                    {v.isAi && (
                      <button
                        type="button"
                        className={styles.linkBtn}
                        onClick={() => applyState({ vector: v.id, tab: 'ledger' })}
                      >
                        Inspect Payloads →
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>

            <div className={styles.splitTwo}>
              <div className={styles.panel}>
                <div className={styles.panelHead}>
                  <h3 className={styles.panelTitle}>Daily Attack Velocity (UTC)</h3>
                  <span className={styles.mono} style={{ fontSize: 11, color: 'var(--muted)' }}>
                    Burnt Sienna = AI · Shaded = All Outside
                  </span>
                </div>
                {telemetry.daily.map(d => (
                  <div key={d.date} className={styles.barRow}>
                    <button type="button" className={styles.linkBtn} onClick={() => pickDay(d.date)}>
                      {fmtShortDate(d.date)}
                    </button>
                    <div className={styles.barTrack}>
                      <div
                        className={styles.barFillAll}
                        style={{ width: `${(d.outside / maxDailyOutside) * 100}%` }}
                      />
                      <div
                        className={styles.barFillAi}
                        style={{ width: `${(d.ai / maxDailyOutside) * 100}%` }}
                      />
                    </div>
                    <span className={styles.num}>
                      {fmt(d.ai)} / {fmt(d.outside)}
                    </span>
                  </div>
                ))}
              </div>

              <div className={styles.panel}>
                <div className={styles.panelHead}>
                  <h3 className={styles.panelTitle}>Requested LLM Tools &amp; MCP RPCs</h3>
                  <span className={styles.mono} style={{ fontSize: 11, color: 'var(--muted)' }}>
                    0 Executed
                  </span>
                </div>
                <div className={styles.chipRow}>
                  {telemetry.tools.map(t => (
                    <button
                      key={t.name}
                      type="button"
                      className={styles.chip}
                      style={{ cursor: 'pointer' }}
                      onClick={() => applyState({ query: t.name, tab: 'ledger' })}
                    >
                      {t.name} ×{fmt(t.count)}
                    </button>
                  ))}
                </div>
                <h4
                  className={styles.panelTitle}
                  style={{ marginTop: 14, marginBottom: 6, fontSize: 11, color: 'var(--muted)' }}
                >
                  MCP JSON-RPC Methods
                </h4>
                <div className={styles.chipRow}>
                  {telemetry.mcpMethods.map(m => (
                    <button
                      key={m.method}
                      type="button"
                      className={styles.chip}
                      style={{ cursor: 'pointer' }}
                      onClick={() => applyState({ query: m.method, tab: 'ledger' })}
                    >
                      {m.method} ×{fmt(m.count)}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className={styles.panel} style={{ marginTop: 16 }}>
              <div className={styles.panelHead}>
                <h3 className={styles.panelTitle}>Top 25 Targeted Model Identifiers</h3>
                <span className={styles.mono} style={{ fontSize: 11, color: 'var(--muted)' }}>
                  Click any model to filter its request payloads · Red = canary model
                </span>
              </div>
              <div className={styles.chipRow}>
                {telemetry.models.map(m => (
                  <button
                    key={m.name}
                    type="button"
                    className={`${styles.chip} ${m.isCanary ? styles.chipCanary : ''}`}
                    style={{ cursor: 'pointer' }}
                    onClick={() => applyState({ query: m.name, tab: 'ledger' })}
                  >
                    {m.name} ({fmt(m.count)})
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* TAB 3: Top 20 Anonymized AI Actors */}
        {activeTab === 'campaigns' && (
          <div className={styles.tabPanel}>
            <div className={styles.tableWrap}>
              <table>
                <thead>
                  <tr>
                    <th>Actor</th>
                    <th>Primary Vector</th>
                    <th className={styles.num}>AI Reqs</th>
                    <th>Ports</th>
                    <th>Models / Tools Probed</th>
                    <th>Observed Behavior</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredCampaigns.map(c => (
                    <tr key={c.actor} className={focusedActor === c.actor ? styles.rowSelected : ''}>
                      <td className={styles.mono}>
                        <strong>{c.actor}</strong>
                        <div style={{ fontSize: 10.5, color: 'var(--muted)' }}>{c.days.map(fmtShortDate).join(', ')}</div>
                      </td>
                      <td className={styles.mono}>{VECTOR_COLORS[c.primaryVector].short}</td>
                      <td className={styles.num}>{fmt(c.aiRequests)}</td>
                      <td className={styles.mono}>{c.ports.map(p => `:${p}`).join(' ')}</td>
                      <td className={styles.mono} style={{ maxWidth: 260 }}>
                        {c.tools.length > 0 && (
                          <div style={{ color: 'var(--bad)' }}>Tools: {c.tools.slice(0, 4).join(', ')}</div>
                        )}
                        {c.mcpMethods.length > 0 && (
                          <div style={{ color: 'var(--accent)' }}>MCP: {c.mcpMethods.join(', ')}</div>
                        )}
                        {c.models.length > 0 && (
                          <div style={{ color: 'var(--muted)' }}>{c.models.slice(0, 3).join(', ')}</div>
                        )}
                      </td>
                      <td style={{ maxWidth: 280, fontSize: 12, color: 'var(--muted)' }}>
                        {c.topSignatures[0] || c.topRoutes.map(r => r.route).join(', ')}
                      </td>
                      <td>
                        <button
                          type="button"
                          className={styles.linkBtn}
                          onClick={() =>
                            applyState({
                              actor: focusedActor === c.actor ? null : c.actor,
                              tab: 'ledger',
                            })
                          }
                        >
                          {focusedActor === c.actor ? 'Clear' : 'View Logs →'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* TAB 5: Deep-Dive Peer Journeys, Daily Archive & Host Containment */}
        {activeTab === 'archive' && (
          <div className={styles.tabPanel}>
            <div className={styles.journeyGrid}>
              <div className={styles.journeyCard}>
                <h3>
                  <a
                    href="https://github.com/caretak3r/attack-box/tree/main/findings/logs"
                    className={styles.linkBtn}
                    target="_blank"
                    rel="noreferrer"
                  >
                    Organized Service Logs (.jsonl on GitHub) →
                  </a>
                </h3>
                <p>
                  34,270 HTTP requests split across all 10 decoy services (Ollama, LiteLLM, Open WebUI, vLLM, LocalAI,
                  ComfyUI, LM Studio, Jupyter, HTTP/HTTPS), 4,004 OTel pre-HTTP TCP/TLS spans, and 3,868 Falco runtime
                  alerts.
                </p>
              </div>
              {journeys.map(j => (
                <div key={j.slug} className={styles.journeyCard}>
                  <h3>
                    <Link href={`/findings/${j.slug}/`} className={styles.linkBtn}>
                      {j.title} →
                    </Link>
                  </h3>
                  <p>{j.summary}</p>
                </div>
              ))}
            </div>

            <div className={styles.splitTwo}>
              <div className={styles.panel}>
                <div className={styles.panelHead}>
                  <h3 className={styles.panelTitle}>Preserved Daily GitHub Reports</h3>
                </div>
                <div className={styles.tableWrap} style={{ maxHeight: 300 }}>
                  <table>
                    <thead>
                      <tr>
                        <th>UTC Date</th>
                        <th className={styles.num}>Outside</th>
                        <th className={styles.num}>AI</th>
                        <th>Archive</th>
                      </tr>
                    </thead>
                    <tbody>
                      {days
                        .slice()
                        .reverse()
                        .map(d => {
                          const td = telemetry.daily.find(x => x.date === d.date)
                          const ghUrl = `https://github.com/caretak3r/attack-box/blob/main/findings/${d.date}/README.md`
                          return (
                            <tr key={d.date}>
                              <td className={styles.mono}>{d.date}</td>
                              <td className={styles.num}>{td ? fmt(td.outside) : '—'}</td>
                              <td className={styles.num}>{td ? fmt(td.ai) : '—'}</td>
                              <td>
                                <a href={ghUrl} className={styles.linkBtn} target="_blank" rel="noreferrer">
                                  README.md →
                                </a>
                              </td>
                            </tr>
                          )
                        })}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className={styles.panel}>
                <div className={styles.panelHead}>
                  <h3 className={styles.panelTitle}>Host Containment &amp; Kernel Logs</h3>
                </div>
                <div className={styles.tableWrap} style={{ maxHeight: 300 }}>
                  <table>
                    <thead>
                      <tr>
                        <th>Host Signal</th>
                        <th className={styles.num}>Total Events</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr>
                        <td className={styles.mono}>CONTAINER-EGRESS-BLOCK</td>
                        <td className={styles.num}>{fmt(telemetry.totals.hostSecurity.egressBlock)}</td>
                      </tr>
                      <tr>
                        <td className={styles.mono}>OUTPUT-DROP</td>
                        <td className={styles.num}>{fmt(telemetry.totals.hostSecurity.outputDrop)}</td>
                      </tr>
                      <tr>
                        <td className={styles.mono}>Retained Falco Events</td>
                        <td className={styles.num}>{fmt(telemetry.totals.hostSecurity.falco)}</td>
                      </tr>
                      <tr>
                        <td className={styles.mono}>METADATA-BLOCK (IMDS)</td>
                        <td className={styles.num}>{fmt(telemetry.totals.hostSecurity.metadataBlock)}</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>
        )}

        <footer className={styles.footnote}>
          PRIVACY &amp; EVIDENCE BOUNDARY: Source and destination IP addresses and authorization credentials are scrubbed
          before publication. Actors are salted opaque IDs. Payloads are rendered as inert text; zero models, tools, or
          commands were executed.
        </footer>
      </div>
    </div>
  )
}
