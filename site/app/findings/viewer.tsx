'use client'

import { useEffect, useMemo, useRef, useState } from 'react'
import dynamic from 'next/dynamic'
import Link from 'next/link'
import { journeys } from './journeys'
import { actorDossiers } from './actors/actors'
import { ledgerMatches, parseLedgerQuery, pickToken, singleValue } from './ledger-query'
import { VECTOR_COLORS, type DayData, type TelemetryDataset, type TelemetryEvent, type VectorId } from './types'
import { Workbench } from './workbench'
import styles from './findings.module.css'

// WebGL loads only when the 3D panel opens.
const ThreatLandscape3D = dynamic(() => import('./ThreatLandscape3D').then(m => m.ThreatLandscape3D), { ssr: false })

type Props = {
  days: DayData[]
  telemetry: TelemetryDataset
}

type ActiveTab = 'dossiers' | 'vectors' | 'campaigns' | 'archive'

const TAB_TO_HASH: Record<ActiveTab, string> = {
  dossiers: 'attack-dossiers',
  vectors: 'attack-taxonomy',
  campaigns: 'top-ai-actors',
  archive: 'peer-journeys',
}

const HASH_TO_TARGET: Record<string, ActiveTab | 'bench'> = {
  'request-logs': 'bench',
  ledger: 'bench',
  logs: 'bench',
  'engagement-timelines': 'bench',
  engagements: 'bench',
  'attack-dossiers': 'dossiers',
  'actor-dossiers': 'dossiers',
  dossiers: 'dossiers',
  'attack-taxonomy': 'vectors',
  vectors: 'vectors',
  taxonomy: 'vectors',
  'top-ai-actors': 'campaigns',
  campaigns: 'campaigns',
  actors: 'campaigns',
  'peer-journeys': 'archive',
  archive: 'archive',
  journeys: 'archive',
}

// Old links carried each filter in its own parameter. They now become query tokens.
const LEGACY_PARAMS: [param: string, field: string][] = [
  ['day', 'day'],
  ['vector', 'vector'],
  ['port', 'port'],
  ['actor', 'client'],
]
const OBSOLETE_PARAMS = ['day', 'vector', 'port', 'actor', 'threat', 'body']

function queryFromParams(params: URLSearchParams): string {
  const parts = [params.get('q') ?? '']
  for (const [param, field] of LEGACY_PARAMS) {
    const value = params.get(param)?.trim()
    if (value && !/\s/.test(value)) parts.push(`${field}:${value}`)
  }
  const threat = params.get('threat')?.trim()
  if (threat === 'any') parts.push('has:threat')
  else if (threat && !/\s/.test(threat)) parts.push(`threat:${threat}`)
  return parts.join(' ').replace(/\s+/g, ' ').trim()
}

// Sets one positive value for a field, or clears the field when value is null.
function withField(query: string, field: string, value: string | null): string {
  const rest = parseLedgerQuery(query)
    .filter(t => t.neg || t.field !== field)
    .map(t => t.raw)
  return [...rest, ...(value ? [`${field}:${value}`] : [])].join(' ')
}

const quote = (text: string) => (/\s/.test(text) ? `"${text}"` : text)

function fmt(n: number): string {
  return n.toLocaleString('en-US')
}

function fmtShortDate(iso: string): string {
  const d = new Date(iso + 'T00:00:00Z')
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' })
}

export function FindingsViewer({ days, telemetry }: Props) {
  const [query, setQuery] = useState('')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [activeTab, setActiveTab] = useState<ActiveTab>('dossiers')
  const benchRef = useRef<HTMLDivElement | null>(null)
  const tabsRef = useRef<HTMLDivElement | null>(null)
  const events = telemetry.events
  // With no query and no event in the link, open the newest RCE payload so the inspector shows real evidence.
  const defaultId = useMemo(
    () => [...events].reverse().find(e => e.body && e.threatTags?.includes('rce'))?.id ?? null,
    [events],
  )

  useEffect(() => {
    const sync = (scroll: boolean) => {
      const url = new URL(window.location.href)
      const q = queryFromParams(url.searchParams)
      const eventId = url.searchParams.get('event')
      setQuery(q)
      setSelectedId(eventId && events.some(e => e.id === eventId) ? eventId : q ? null : defaultId)
      const target = HASH_TO_TARGET[url.hash.replace(/^#/, '').trim().toLowerCase()] ?? null
      if (target && target !== 'bench') setActiveTab(target)

      if (OBSOLETE_PARAMS.some(k => url.searchParams.has(k))) {
        for (const k of OBSOLETE_PARAMS) url.searchParams.delete(k)
        if (q) url.searchParams.set('q', q)
        window.history.replaceState(null, '', url)
      }
      if (scroll && target) {
        requestAnimationFrame(() => (target === 'bench' ? benchRef : tabsRef).current?.scrollIntoView({ block: 'start' }))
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
  }, [events, defaultId])

  const writeUrl = (patch: { q?: string; event?: string | null; hash?: string }, mode: 'push' | 'replace') => {
    const url = new URL(window.location.href)
    if (patch.q !== undefined) {
      if (patch.q.trim()) url.searchParams.set('q', patch.q)
      else url.searchParams.delete('q')
    }
    if (patch.event !== undefined) {
      if (patch.event) url.searchParams.set('event', patch.event)
      else url.searchParams.delete('event')
    }
    if (patch.hash !== undefined) url.hash = patch.hash
    if (url.href !== window.location.href) {
      window.history[mode === 'replace' ? 'replaceState' : 'pushState'](null, '', url)
    }
  }

  const changeQuery = (q: string, mode: 'push' | 'replace' = 'push') => {
    setQuery(q)
    writeUrl({ q }, mode)
  }
  const select = (id: string | null) => {
    setSelectedId(id)
    writeUrl({ event: id }, 'replace')
  }
  const showInBench = (q: string) => {
    changeQuery(q.replace(/\s+/g, ' ').trim())
    benchRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }
  const pickTab = (tab: ActiveTab) => {
    setActiveTab(tab)
    writeUrl({ hash: `#${TAB_TO_HASH[tab]}` }, 'push')
  }

  const tokens = useMemo(() => parseLedgerQuery(query), [query])
  const day = singleValue(tokens, 'day')
  const selectedDay = day && telemetry.window.days.includes(day) ? day : null
  const vectorToken = singleValue(tokens, 'vector')
  const activeVector: VectorId | 'all' =
    vectorToken && Object.hasOwn(VECTOR_COLORS, vectorToken) ? (vectorToken as VectorId) : 'all'
  const portToken = Number(singleValue(tokens, 'port') ?? NaN)
  const activePort = Number.isInteger(portToken) ? portToken : null
  const clientToken = singleValue(tokens, 'client')
  const focusedActor = clientToken ? events.find(e => e.actor.toLowerCase() === clientToken)?.actor ?? null : null

  // The exported matrix counts every outside request but splits only by day, port and vector.
  // For any other search the 3D view counts the matching published requests instead.
  const matrixExact = tokens.every(t =>
    t.neg ? false : t.field === 'day' ? !!selectedDay : t.field === 'port' ? activePort !== null : t.field === 'vector' && activeVector !== 'all',
  )
  const activeMatrix = matrixExact ? (selectedDay && telemetry.matrixByDay?.[selectedDay]) || telemetry.matrix : undefined

  // Per-day or all-day vector counts for the taxonomy cards
  const vectorCountsForSelection = useMemo(() => {
    if (!selectedDay) {
      return Object.fromEntries(telemetry.vectors.map(v => [v.id, v.count])) as Record<string, number>
    }
    return telemetry.daily.find(x => x.date === selectedDay)?.vectors ?? {}
  }, [selectedDay, telemetry.daily, telemetry.vectors])

  // With a query, list only the actors that have matching requests.
  const filteredCampaigns = useMemo(() => {
    if (tokens.length === 0) return telemetry.campaigns
    const actors = new Set(events.filter(e => ledgerMatches(e, tokens)).map(e => e.actor))
    return telemetry.campaigns.filter(c => actors.has(c.actor))
  }, [telemetry.campaigns, events, tokens])

  const maxDailyOutside = Math.max(1, ...telemetry.daily.map(d => d.outside))
  const totals = telemetry.totals

  const landscape = (found: TelemetryEvent[], showLog: (id?: string) => void) => (
    <ThreatLandscape3D
      events={found}
      personas={telemetry.personas}
      vectors={telemetry.vectors}
      matrix={activeMatrix}
      days={telemetry.window.days}
      selectedDay={selectedDay}
      selectedEventId={selectedId}
      selectedActor={focusedActor}
      activeVector={activeVector}
      activePort={activePort}
      onSelectEvent={ev => {
        select(ev?.id ?? null)
        if (ev) showLog(ev.id)
      }}
      onSelectPortVector={(port, vec) => {
        const same = activePort === port && activeVector === vec
        changeQuery(withField(withField(query, 'port', same ? null : String(port)), 'vector', same ? null : vec))
        showLog()
      }}
    />
  )

  return (
    <div className={styles.container}>
      <div className={`${styles.inner} ${styles.innerTop}`}>
        <header className={styles.header}>
          <div>
            <p className={styles.eyebrow}>
              ATTACKBOX HONEYPOT ARCHIVE · {telemetry.window.days[0]} → {telemetry.window.days[telemetry.window.days.length - 1]} UTC
            </p>
            <h1 className={styles.title}>AI Threat Findings</h1>
            <p className={styles.subtitle}>
              Real traffic captured across ten public AI API decoys. Search the request log, click a field or a client to
              filter, and open any request to read its headers, payload and engagement thread.
            </p>
          </div>
        </header>

        <section className={styles.kpiGrid} aria-label="Key telemetry totals">
          <div className={styles.kpiCell}>
            <div className={styles.kpiLabel}>Outside Requests</div>
            <div className={styles.kpiValue}>{fmt(totals.outsideRequests)}</div>
            <div className={styles.kpiSub}>{fmt(totals.distinctActors)} distinct peers</div>
          </div>
          <div className={styles.kpiCell}>
            <div className={styles.kpiLabel}>AI-Targeted</div>
            <div className={`${styles.kpiValue} ${styles.kpiAccent}`}>{fmt(totals.aiRequests)}</div>
            <div className={styles.kpiSub}>{fmt(totals.distinctAiActors)} AI-probing actors</div>
          </div>
          <div className={styles.kpiCell}>
            <div className={styles.kpiLabel}>Tool-Call Hijack</div>
            <div className={styles.kpiValue}>{fmt(totals.toolHijackRequests)}</div>
            <div className={styles.kpiSub}>inspect_file, Bash, exec</div>
          </div>
          <div className={styles.kpiCell}>
            <div className={styles.kpiLabel}>WebUI RCE + MCP</div>
            <div className={styles.kpiValue}>{fmt(totals.openWebuiRceRequests + totals.mcpRequests)}</div>
            <div className={styles.kpiSub}>tools/create + JSON-RPC</div>
          </div>
          <div className={styles.kpiCell}>
            <div className={styles.kpiLabel}>Canary &amp; Probes</div>
            <div className={styles.kpiValue}>{fmt(totals.canaryFingerprintRequests)}</div>
            <div className={styles.kpiSub}>anti-honeypot &amp; math traps</div>
          </div>
          <div className={styles.kpiCell}>
            <div className={styles.kpiLabel}>Egress Blocks</div>
            <div className={styles.kpiValue}>{fmt(totals.hostSecurity.egressBlock)}</div>
            <div className={styles.kpiSub}>{fmt(totals.hostSecurity.falco)} Falco · 0 execs</div>
          </div>
        </section>
      </div>

      <div ref={benchRef} id="request-logs" className={styles.bench}>
        <Workbench
          events={events}
          vectors={telemetry.vectors}
          campaigns={telemetry.campaigns}
          query={query}
          onQuery={changeQuery}
          selectedId={selectedId}
          onSelect={select}
          landscape={landscape}
        />
      </div>

      <div className={styles.inner}>
        <div
          ref={tabsRef}
          id={TAB_TO_HASH[activeTab]}
          className={styles.tabs}
          role="tablist"
          aria-label="More findings views"
        >
          <button
            type="button"
            role="tab"
            className={styles.tabBtn}
            aria-selected={activeTab === 'dossiers'}
            onClick={() => pickTab('dossiers')}
          >
            Actor Dossiers ({actorDossiers.length})
          </button>
          <button
            type="button"
            role="tab"
            className={styles.tabBtn}
            aria-selected={activeTab === 'vectors'}
            onClick={() => pickTab('vectors')}
          >
            Attack Taxonomy &amp; Models
          </button>
          <button
            type="button"
            role="tab"
            className={styles.tabBtn}
            aria-selected={activeTab === 'campaigns'}
            onClick={() => pickTab('campaigns')}
          >
            Top 20 AI Actors ({filteredCampaigns.length})
          </button>
          <button
            type="button"
            role="tab"
            className={styles.tabBtn}
            aria-selected={activeTab === 'archive'}
            onClick={() => pickTab('archive')}
          >
            Peer Journeys &amp; Daily Archive
          </button>
        </div>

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
                        onClick={() => showInBench(withField(query, 'vector', v.id))}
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
                    <button type="button" className={styles.linkBtn} onClick={() => showInBench(withField(query, 'day', d.date))}>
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
                      onClick={() => showInBench(quote(t.name))}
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
                      onClick={() => showInBench(quote(m.method))}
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
                    onClick={() => showInBench(quote(m.name))}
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
                          onClick={() => showInBench(pickToken(query, 'client', c.actor))}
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
