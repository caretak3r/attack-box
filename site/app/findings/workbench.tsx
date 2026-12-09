'use client'

import { useDeferredValue, useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react'
import {
  hasToken,
  ledgerFacetValues,
  ledgerMatches,
  parseLedgerQuery,
  pickToken,
  removeToken,
  toggleToken,
  type LedgerToken,
} from './ledger-query'
import type { TelemetryCampaign, TelemetryEvent, TelemetryVector } from './types'
import styles from './workbench.module.css'

type Props = {
  events: TelemetryEvent[]
  vectors: TelemetryVector[]
  campaigns: TelemetryCampaign[]
  query: string
  onQuery: (query: string, mode?: 'push' | 'replace') => void
  selectedId: string | null
  onSelect: (id: string | null) => void
  // Rendered only while the 3D dialog is open, so the page loads without WebGL.
  // `showLog` closes the dialog and shows the request log: the row for `id`, or the newest row.
  landscape: (events: TelemetryEvent[], showLog: (id?: string) => void) => ReactNode
}

type Tab = 'request' | 'payload' | 'engagement' | 'client'
type Talker = { actor: string; n: number; top: string }

const PAGE = 200
const SAVED: [string, string][] = [
  ['Tool hijack', 'vector:tool_hijack'],
  ['Open WebUI RCE', 'vector:openwebui_rce'],
  ['MCP probes', 'vector:mcp_probe'],
  ['Credential replay', 'engagement.event:credential_presented'],
  ['Prompts', 'has:prompt'],
  ['RCE payloads', 'threat:rce'],
]
const RAIL: [string, string, number][] = [
  ['Vector', 'vector', 10],
  ['Client', 'client', 8],
  ['Port', 'port', 10],
  ['Day', 'day', 10],
  ['Status', 'status', 6],
  ['Threat', 'threat', 8],
  ['Engagement', 'engagement.event', 4],
]
const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']
const HAS: [string, string][] = [
  ['query', 'Query string'],
  ['body', 'Body'],
  ['prompt', 'Prompt'],
  ['tools', 'Tool calls'],
  ['engagement', 'Engagement'],
]

const fmt = (n: number) => n.toLocaleString('en-US')

function rankClients(events: TelemetryEvent[]): Talker[] {
  const byActor = new Map<string, { n: number; vec: Map<string, number> }>()
  for (const e of events) {
    const t = byActor.get(e.actor) ?? { n: 0, vec: new Map<string, number>() }
    t.n += 1
    t.vec.set(e.vector, (t.vec.get(e.vector) ?? 0) + 1)
    byActor.set(e.actor, t)
  }
  return [...byActor]
    .map(([actor, t]) => ({ actor, n: t.n, top: [...t.vec].sort((a, b) => b[1] - a[1])[0][0] }))
    .sort((a, b) => b.n - a.n || a.actor.localeCompare(b.actor))
}

function facetCounts(events: TelemetryEvent[], tokens: LedgerToken[], field: string): Map<string, number> {
  const counts = new Map<string, number>()
  for (const e of events) {
    if (!ledgerMatches(e, tokens, field)) continue
    for (const v of ledgerFacetValues(e, field)) counts.set(v, (counts.get(v) ?? 0) + 1)
  }
  return counts
}

/* Syntax highlighting. Parts become React text nodes, so captured text never reaches the DOM as markup. */
type Part = [cls: string, text: string]

function jsonParts(text: string): Part[] {
  const parts: Part[] = []
  const re = /("(?:\\.|[^"\\])*")(\s*:)?|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|\b(true|false|null)\b|([{}[\],])/g
  let i = 0
  for (let m = re.exec(text); m; m = re.exec(text)) {
    parts.push(['', text.slice(i, m.index)])
    if (m[1]) parts.push([m[2] ? 'k' : 's', m[1]], ['p', m[2] ?? ''])
    else if (m[3]) parts.push(['n', m[3]])
    else if (m[4]) parts.push(['l', m[4]])
    else parts.push(['p', m[5]])
    i = re.lastIndex
  }
  parts.push(['', text.slice(i)])
  return parts
}

const KEYWORDS = new Set(
  'import from as def class return if elif else for while in not and or try except finally with lambda yield raise pass break continue None True False function const let var new await async this typeof echo then fi do done case esac export local sudo curl wget bash sh python3 rm chmod cat'.split(
    ' ',
  ),
)

function codeParts(text: string): Part[] {
  const parts: Part[] = []
  const re = /(#[^\n]*|\/\/[^\n]*)|("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`[^`]*`)|\b(\d+(?:\.\d+)?)\b|\b([A-Za-z_]\w*)(\s*\()?/g
  let i = 0
  for (let m = re.exec(text); m; m = re.exec(text)) {
    parts.push(['', text.slice(i, m.index)])
    if (m[1]) parts.push(['c', m[1]])
    else if (m[2]) parts.push(['s', m[2]])
    else if (m[3]) parts.push(['n', m[3]])
    else parts.push([KEYWORDS.has(m[4]) ? 'kw' : m[5] ? 'fn' : '', m[4]], ['p', m[5] ?? ''])
    i = re.lastIndex
  }
  parts.push(['', text.slice(i)])
  return parts
}

const looksLikeCode = (s: string) =>
  s.length > 60 && s.includes('\n') && /(import |def |function |subprocess|exec\(|eval\(|\$\(|curl |wget |=>|;\s*$|class |os\.)/m.test(s)

function embeddedCode(value: unknown, path = '', out: [string, string][] = []): [string, string][] {
  if (typeof value === 'string') {
    if (looksLikeCode(value)) out.push([path || 'value', value])
  } else if (Array.isArray(value)) {
    value.forEach((v, i) => embeddedCode(v, `${path}[${i}]`, out))
  } else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) embeddedCode(v, path ? `${path}.${k}` : k, out)
  }
  return out
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}

function Code({ parts, prose }: { parts: Part[]; prose?: boolean }) {
  return (
    <pre className={prose ? `${styles.code} ${styles.prose}` : styles.code}>
      {parts.map(([cls, text], i) => (cls ? <span key={i} className={styles[cls]}>{text}</span> : text))}
    </pre>
  )
}

function Box({ title, meta, children, raw }: { title: string; meta?: string; children: ReactNode; raw?: boolean }) {
  return (
    <div className={styles.box}>
      <div className={styles.ph}>
        <span className={styles.label}>{title}</span>
        {meta && <span className={styles.meta}>{meta}</span>}
      </div>
      {raw ? children : <div className={styles.bb}>{children}</div>}
    </div>
  )
}

function Kv({ rows }: { rows: [string, string | number | undefined | null, boolean?][] }) {
  return (
    <dl className={styles.kv}>
      {rows
        .filter(([, v]) => v !== undefined && v !== null && v !== '')
        .map(([k, v, mono]) => (
          <div key={k} className={styles.kvRow}>
            <dt>{k}</dt>
            <dd className={mono ? styles.mono : undefined}>{String(v)}</dd>
          </div>
        ))}
    </dl>
  )
}

function Panel({
  className,
  title,
  meta,
  extra,
  children,
}: {
  className?: string
  title: string
  meta?: string
  extra?: ReactNode
  children: ReactNode
}) {
  return (
    <section className={`${styles.panel} ${className ?? ''}`} aria-label={title}>
      <div className={styles.ph}>
        <span className={styles.label}>{title}</span>
        {meta && <span className={styles.meta}>{meta}</span>}
        {extra}
      </div>
      {children}
    </section>
  )
}

export function Workbench({ events, vectors, campaigns, query, onQuery, selectedId, onSelect, landscape }: Props) {
  const newest = useMemo(() => [...events].reverse(), [events])
  const byId = useMemo(() => new Map(events.map(e => [e.id, e])), [events])
  const vectorMeta = useMemo(() => new Map(vectors.map(v => [v.id as string, v])), [vectors])
  const allTalkers = useMemo(() => rankClients(events), [events])
  const threads = useMemo(() => {
    const byEngagement = new Map<string, TelemetryEvent[]>()
    for (const e of events) {
      if (!e.engagement) continue
      const list = byEngagement.get(e.engagement.id)
      if (list) list.push(e)
      else byEngagement.set(e.engagement.id, [e])
    }
    for (const list of byEngagement.values()) {
      list.sort((a, b) => a.time.localeCompare(b.time) || a.id.localeCompare(b.id, 'en', { numeric: true }))
    }
    return byEngagement
  }, [events])

  const [draft, setDraft] = useState(query)
  const [shown, setShown] = useState(PAGE)
  const [showAllTalkers, setShowAllTalkers] = useState(false)
  const [landOpen, setLandOpen] = useState(false)
  const landRef = useRef<HTMLDialogElement | null>(null)
  const openLand = () => {
    setLandOpen(true)
    landRef.current?.showModal()
  }
  const showLog = (id?: string) => {
    landRef.current?.close()
    const at = id ? found.findIndex(e => e.id === id) : -1
    if (at >= shown) setShown(Math.ceil((at + 1) / PAGE) * PAGE)
    requestAnimationFrame(() => {
      const list = listRef.current
      const row = id ? list?.querySelector(`[data-id="${id}"]`) : null
      if (row) row.scrollIntoView({ block: 'center' })
      else {
        list?.scrollTo({ top: 0 })
        list?.scrollIntoView({ block: 'nearest' })
      }
    })
  }
  const [tab, setTab] = useState<Tab>('payload')
  const inputRef = useRef<HTMLInputElement | null>(null)
  const listRef = useRef<HTMLDivElement | null>(null)

  // The URL is the source of truth; typing updates it in place, other controls push a history entry.
  // True while the box holds typed text that is not submitted yet; any query change from elsewhere ends it.
  const typing = useRef(false)
  useEffect(() => {
    if (query !== draft) typing.current = false
    setDraft(query)
  }, [query])
  const deferred = useDeferredValue(draft)
  const tokens = useMemo(() => parseLedgerQuery(deferred), [deferred])
  const found = useMemo(() => newest.filter(e => ledgerMatches(e, tokens)), [newest, tokens])
  useEffect(() => setShown(PAGE), [deferred])
  // A submitted filter clears an inspected request it no longer matches. Typing does not, and a thread
  // step outside the current filter stays open until the next search.
  useEffect(() => {
    if (!typing.current && selectedId && !found.some(e => e.id === selectedId)) onSelect(null)
  }, [found])

  const commit = (next: string) => {
    typing.current = false
    onQuery(next.replace(/\s+/g, ' ').trim(), 'push')
  }
  const toggle = (token: string) => commit(toggleToken(draft, token))
  const pickClient = (actor: string) => commit(pickToken(draft, 'client', actor))

  const savedCounts = useMemo(
    () =>
      SAVED.map(([, token]) => {
        const extra = parseLedgerQuery(token)
        const rest = tokens.filter(t => t.raw.toLowerCase() !== token.toLowerCase())
        return newest.reduce((n, e) => n + (ledgerMatches(e, [...rest, ...extra]) ? 1 : 0), 0)
      }),
    [newest, tokens],
  )

  const talkers = useMemo(() => {
    const ranked = rankClients(newest.filter(e => ledgerMatches(e, tokens, 'client')))
    for (const t of tokens) {
      if (t.field !== 'client' || t.neg || ranked.some(r => r.actor.toLowerCase() === t.value)) continue
      ranked.unshift({ actor: allTalkers.find(r => r.actor.toLowerCase() === t.value)?.actor ?? t.value, n: 0, top: '' })
    }
    return ranked
  }, [newest, tokens, allTalkers])

  const rail = useMemo(
    () =>
      RAIL.map(([label, field, limit]) => ({
        label,
        field,
        values: [...facetCounts(newest, tokens, field)].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, limit),
      })).filter(g => g.values.length > 0),
    [newest, tokens],
  )
  const methodCounts = useMemo(() => facetCounts(newest, tokens, 'method'), [newest, tokens])
  const hasCounts = useMemo(() => facetCounts(newest, tokens, 'has'), [newest, tokens])
  const methods = [...METHODS, ...[...methodCounts.keys()].filter(m => !METHODS.includes(m))]

  const selected = selectedId ? byId.get(selectedId) ?? null : null
  const index = selected ? found.findIndex(e => e.id === selected.id) : -1
  const hasPayload = !!selected && !!(selected.body || selected.promptPreview)
  const activeTab: Tab =
    (tab === 'payload' && !hasPayload) || (tab === 'engagement' && !selected?.engagement) ? 'request' : tab

  const select = (id: string | null) => {
    onSelect(id)
    if (!id) return
    requestAnimationFrame(() => listRef.current?.querySelector(`[data-id="${id}"]`)?.scrollIntoView({ block: 'nearest' }))
  }
  const step = (delta: number) => {
    const next = found[index < 0 ? 0 : index + delta]
    if (next) select(next.id)
  }
  const onKeyDown = (ev: KeyboardEvent<HTMLElement>) => {
    const target = ev.target as HTMLElement
    if (target.closest('input, textarea')) {
      if (ev.key === 'Escape') target.blur()
      return
    }
    if (ev.key === 'Escape' && selected) onSelect(null)
    else if (ev.key === '/') {
      ev.preventDefault()
      inputRef.current?.focus()
    } else if (ev.key === 'j' || ev.key === 'k') step(ev.key === 'j' ? 1 : -1)
  }

  const vectorShort = (id: string) => vectorMeta.get(id)?.short ?? id
  const campaign = selected ? campaigns.find(c => c.actor === selected.actor) : undefined
  const talker = selected ? allTalkers.find(t => t.actor === selected.actor) : undefined

  const [copied, setCopied] = useState<string | null>(null)
  const copyRequest = async (e: TelemetryEvent) => {
    const text = [`${e.method} ${e.rawPath} HTTP/1.1`, ...Object.entries(e.headers).map(([k, v]) => `${k}: ${v}`), '', e.body].join('\n')
    try {
      await navigator.clipboard.writeText(text)
      setCopied(e.id)
      setTimeout(() => setCopied(null), 1500)
    } catch {
      // clipboard permission denied: nothing to report
    }
  }
  const downloadFound = () => {
    const blob = new Blob([found.map(e => JSON.stringify(e)).join('\n') + '\n'], { type: 'application/x-ndjson' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'attackbox-requests.jsonl'
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className={styles.wb} onKeyDown={onKeyDown}>
      <div className={styles.app}>
        <nav className={styles.rail} aria-label="Fields">
          <Panel className={styles.fields} title="Fields" meta="click to filter">
            <div className={styles.pb}>
              {rail.map(g => (
                <div key={g.field} className={styles.facet} role="group" aria-label={g.label}>
                  <span className={styles.label}>{g.label}</span>
                  {g.values.map(([v, n]) => (
                    <button
                      key={v}
                      type="button"
                      aria-pressed={hasToken(draft, `${g.field}:${v}`)}
                      onClick={() => (g.field === 'client' ? pickClient(v) : toggle(`${g.field}:${v}`))}
                    >
                      <span>{g.field === 'vector' ? vectorShort(v) : g.field === 'port' ? `:${v}` : v}</span>
                      <span>{fmt(n)}</span>
                    </button>
                  ))}
                </div>
              ))}
            </div>
          </Panel>
        </nav>

        <div className={styles.center}>
          <Panel title="Query" meta={`${fmt(found.length)} of ${fmt(events.length)} requests`}>
            <div className={styles.pb}>
              <div className={styles.qbox}>
                <label className={styles.prompt} htmlFor="findings-query">
                  Query
                </label>
                <input
                  id="findings-query"
                  ref={inputRef}
                  type="search"
                  spellCheck={false}
                  autoComplete="off"
                  value={draft}
                  placeholder={'client:Actor-04 vector:tool_hijack -status:404 "system prompt"'}
                  onChange={ev => {
                    typing.current = true
                    setDraft(ev.target.value)
                    onQuery(ev.target.value, 'replace')
                  }}
                  onKeyDown={ev => {
                    if (ev.key !== 'Enter') return
                    typing.current = false
                    if (selected && !ledgerMatches(selected, parseLedgerQuery(draft))) onSelect(null)
                  }}
                />
                <button type="button" className={styles.clear} onClick={() => commit('')}>
                  Clear
                </button>
              </div>
              <div className={styles.qmeta}>
                {tokens.length === 0 && <span className={styles.label}>No filter: every exported request, newest first</span>}
                {tokens.map((t, i) => (
                  <span key={`${t.raw}-${i}`} className={t.neg ? `${styles.tok} ${styles.neg}` : styles.tok}>
                    <b>
                      {t.neg ? 'NOT ' : ''}
                      {t.field ?? 'text'}
                    </b>
                    <span>{t.value}</span>
                    <button type="button" aria-label={`Remove ${t.raw}`} onClick={() => commit(removeToken(draft, t.raw))}>
                      ×
                    </button>
                  </span>
                ))}
              </div>
              <div className={styles.savedRow}>
                <span className={styles.label}>Searches</span>
                <div className={styles.chips}>
                  {SAVED.map(([label, token], i) => (
                    <button key={token} type="button" className={styles.chip} aria-pressed={hasToken(draft, token)} onClick={() => toggle(token)}>
                      {label}
                      <span className={styles.n}>{fmt(savedCounts[i])}</span>
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </Panel>

          <Panel
            className={showAllTalkers ? `${styles.talkers} ${styles.all}` : styles.talkers}
            title="Top talkers"
            meta={
              tokens.length
                ? `${fmt(talkers.filter(t => t.n).length)} of ${fmt(allTalkers.length)} clients match`
                : 'clients by request count'
            }
            extra={
              talkers.length > 24 && (
                <button type="button" onClick={() => setShowAllTalkers(v => !v)}>
                  {showAllTalkers ? 'Top 24' : `Show all ${fmt(talkers.length)}`}
                </button>
              )
            }
          >
            <div className={styles.pb}>
              <div className={styles.chips}>
                {talkers.length === 0 && <p className={styles.note}>No client matches the query.</p>}
                {talkers.slice(0, showAllTalkers ? talkers.length : 24).map(t => (
                  <button
                    key={t.actor}
                    type="button"
                    className={styles.chip}
                    aria-pressed={hasToken(draft, `client:${t.actor}`)}
                    title={t.n ? `${fmt(t.n)} matching requests · mostly ${vectorMeta.get(t.top)?.label ?? t.top}` : 'No requests match the other filters'}
                    onClick={() => pickClient(t.actor)}
                  >
                    {t.actor}
                    <span className={styles.n}>{fmt(t.n)}</span>
                    {t.top && <span className={styles.vec}>{vectorShort(t.top)}</span>}
                  </button>
                ))}
              </div>
            </div>
          </Panel>

          <button type="button" className={styles.land} onClick={openLand} aria-haspopup="dialog">
            Threat landscape · 3D<span className={styles.meta}>opens full screen</span>
          </button>
          {/* Keys stop here so j, k and Esc in the 3D view never move or clear the log selection. */}
          <dialog
            ref={landRef}
            className={styles.landDialog}
            aria-label="Threat landscape 3D"
            onClose={() => setLandOpen(false)}
            onKeyDown={ev => ev.stopPropagation()}
            onClick={ev => ev.target === ev.currentTarget && ev.currentTarget.close()}
          >
            <div className={styles.landHead}>
              Threat landscape · 3D
              <span className={styles.meta}>
                {found.length.toLocaleString('en-US')} requests match · click a building to filter
              </span>
              <button type="button" className={styles.secondary} onClick={() => landRef.current?.close()}>
                Close
              </button>
            </div>
            {landOpen && <div className={styles.landBody}>{landscape(found, showLog)}</div>}
          </dialog>

          <Panel
            className={styles.log}
            title="Request log"
            meta={`newest first · ${fmt(Math.min(shown, found.length))} of ${fmt(found.length)} shown`}
            extra={
              found.length > 0 && (
                <button type="button" onClick={downloadFound} title="Download the matching requests as JSON Lines">
                  .jsonl ↓
                </button>
              )
            }
          >
            <div className={styles.lf}>
              <div className={styles.grp} role="group" aria-label="Method">
                <span className={styles.label}>Method</span>
                {methods.map(m => {
                  const token = `method:${m}`
                  const n = methodCounts.get(m) ?? 0
                  const on = hasToken(draft, token)
                  return (
                    <button key={m} type="button" className={styles.chip} aria-pressed={on} disabled={!n && !on} onClick={() => toggle(token)}>
                      {m}
                      <span className={styles.n}>{fmt(n)}</span>
                    </button>
                  )
                })}
              </div>
              <div className={styles.grp} role="group" aria-label="Has">
                <span className={styles.label}>Has</span>
                {HAS.map(([v, label]) => {
                  const token = `has:${v}`
                  const n = hasCounts.get(v) ?? 0
                  const on = hasToken(draft, token)
                  return (
                    <button key={v} type="button" className={styles.chip} aria-pressed={on} disabled={!n && !on} onClick={() => toggle(token)}>
                      {label}
                      <span className={styles.n}>{fmt(n)}</span>
                    </button>
                  )
                })}
              </div>
            </div>
            <div className={`${styles.pb} ${styles.list}`} ref={listRef}>
              {found.length === 0 ? (
                <div className={styles.empty}>No requests match. Remove a token or clear the query.</div>
              ) : (
                <>
                  <table>
                    <colgroup>
                      <col style={{ width: 132 }} />
                      <col style={{ width: 104 }} />
                      <col style={{ width: 60 }} />
                      <col />
                      <col style={{ width: 70 }} />
                    </colgroup>
                    <thead>
                      <tr>
                        <th scope="col">Time (UTC)</th>
                        <th scope="col" title="Salted ID per source address. Raw addresses never leave the host.">
                          Client
                        </th>
                        <th scope="col">Port</th>
                        <th scope="col">Request</th>
                        <th scope="col">Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {found.slice(0, shown).map(e => {
                        const preview = e.promptPreview || (e.toolNames.length ? `tools: ${e.toolNames.join(', ')}` : '')
                        return (
                          <tr
                            key={e.id}
                            data-id={e.id}
                            tabIndex={0}
                            aria-selected={e.id === selectedId}
                            onClick={() => select(e.id)}
                            onKeyDown={ev => {
                              if (ev.target !== ev.currentTarget || (ev.key !== 'Enter' && ev.key !== ' ')) return
                              ev.preventDefault()
                              select(e.id)
                            }}
                          >
                            <td className={styles.t}>{e.time.slice(5, 19).replace('T', ' ')}</td>
                            <td>
                              <button
                                type="button"
                                className={styles.actorLink}
                                title="Filter to this client"
                                onClick={ev => {
                                  ev.stopPropagation()
                                  pickClient(e.actor)
                                }}
                              >
                                {e.actor}
                              </button>
                            </td>
                            <td className={styles.t}>:{e.port}</td>
                            <td className={styles.r}>
                              {e.engagement && (
                                <span className={`${styles.badge} ${e.engagement.event === 'loot_issued' ? styles.loot : styles.cred}`}>
                                  {e.engagement.event === 'loot_issued' ? 'LOOT' : 'CRED'}
                                </span>
                              )}
                              {(e.threatTags ?? []).slice(0, 2).map(tag => (
                                <span key={tag} className={`${styles.badge} ${styles.tag}`}>
                                  {tag.toUpperCase()}
                                </span>
                              ))}
                              <span className={styles.m}>{e.method}</span>
                              {e.rawPath || e.route}
                              {preview && <span className={styles.pv}>{preview}</span>}
                            </td>
                            <td className={`${styles.t} ${styles[`s${Math.floor(e.status / 100)}`] ?? ''}`}>{e.status}</td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                  {found.length > shown && (
                    <button type="button" className={styles.more} onClick={() => setShown(n => n + PAGE)}>
                      Older: show {PAGE} more · {fmt(found.length - shown)} hidden
                    </button>
                  )}
                </>
              )}
            </div>
          </Panel>
        </div>

        <aside className={selected ? styles.insp : `${styles.insp} ${styles.inspEmpty}`} aria-label="Request inspector">
          <div className={styles.ph}>
            <span className={styles.label}>Inspector</span>
            {selected && (
              <span className={styles.meta}>
                {selected.id} · {selected.persona}
              </span>
            )}
          </div>
          {!selected ? (
            <div className={styles.insEmpty}>
              <div>
                <p>Select a request to read the full request, payload, engagement thread and client.</p>
                <p className={styles.note}>
                  <kbd>j</kbd> <kbd>k</kbd> move · <kbd>/</kbd> query · <kbd>Esc</kbd> close
                </p>
              </div>
            </div>
          ) : (
            <>
              <div className={styles.ihead}>
                <div>
                  <span className={styles.label}>{selected.time.replace('T', ' ').slice(0, 19)} UTC</span>
                  <h3>
                    {selected.method} {selected.rawPath || selected.route}
                  </h3>
                </div>
                <div className={styles.ctl}>
                  <button type="button" aria-label="Newer request" disabled={index <= 0} onClick={() => step(-1)}>
                    ↑
                  </button>
                  <button type="button" aria-label="Older request" disabled={index < 0 || index >= found.length - 1} onClick={() => step(1)}>
                    ↓
                  </button>
                  <button type="button" onClick={() => onSelect(null)}>
                    Close
                  </button>
                </div>
              </div>
              <div className={styles.tabs} role="tablist" aria-label="Request details">
                {(
                  [
                    ['request', 'Request', false],
                    ['payload', 'Payload', !hasPayload],
                    ['engagement', 'Engagement', !selected.engagement],
                    ['client', 'Client', false],
                  ] as [Tab, string, boolean][]
                ).map(([id, label, off]) => (
                  <button key={id} type="button" role="tab" aria-selected={activeTab === id} disabled={off} onClick={() => setTab(id)}>
                    {label}
                  </button>
                ))}
              </div>
              <div className={styles.ibody} role="tabpanel">
                {activeTab === 'request' && (
                  <>
                    <Box title="Request">
                      <Kv
                        rows={[
                          ['Client', selected.actor, true],
                          ['Port', `:${selected.port} · ${selected.persona}`],
                          ['Status', selected.status, true],
                          ['Query string', selected.hasQuery ? 'present · text not published' : ''],
                          ['Content', selected.relay ? 'relay of a harvested key · its users’ text not published' : ''],
                          ['Vector', vectorMeta.get(selected.vector)?.label ?? selected.vector],
                          ['Threat tags', (selected.threatTags ?? []).join(', ')],
                          ['Model', selected.model, true],
                          ['Tools', selected.toolNames.join(', '), true],
                          ['MCP method', selected.mcpMethod, true],
                          ['Bytes', selected.bytes ? fmt(selected.bytes) : ''],
                        ]}
                      />
                    </Box>
                    <Box title="Headers" meta="scrubbed">
                      <Kv rows={Object.entries(selected.headers).map(([k, v]) => [k, v, true])} />
                    </Box>
                    <div className={styles.actions}>
                      <button type="button" className={styles.primary} onClick={() => pickClient(selected.actor)}>
                        Filter to {selected.actor}
                      </button>
                      <button type="button" className={styles.secondary} onClick={() => copyRequest(selected)}>
                        {copied === selected.id ? 'Copied' : 'Copy HTTP + body'}
                      </button>
                    </div>
                  </>
                )}
                {activeTab === 'payload' && <Payload event={selected} />}
                {activeTab === 'engagement' && selected.engagement && (
                  <>
                    <Box title="Engagement" meta={selected.engagement.state_limited ? 'state limited' : undefined}>
                      <Kv
                        rows={[
                          ['ID', selected.engagement.id, true],
                          ['Event', selected.engagement.event, true],
                          ['Local write', selected.engagement.response_write, true],
                          ['Prerequisite', selected.engagement.prerequisite, true],
                          ['Request ID', selected.engagement.request_id, true],
                          ['Issued by', selected.engagement.issued_request_id, true],
                          ['Response SHA-256', selected.engagement.response_sha256, true],
                          ['Peer change', selected.engagement.peer_change === undefined ? '' : String(selected.engagement.peer_change), true],
                        ]}
                      />
                    </Box>
                    <Thread events={threads.get(selected.engagement.id) ?? [selected]} current={selected.id} onSelect={select} />
                    <button type="button" className={styles.primary} onClick={() => commit(`engagement:${selected.engagement?.id}`)}>
                      Show only this engagement
                    </button>
                    <p className={styles.note}>
                      A complete local write does not prove client receipt, reading or SDK execution. Missing evidence is not
                      abandonment.
                    </p>
                  </>
                )}
                {activeTab === 'client' && (
                  <>
                    <Box title="Client" meta="salted ID, no address">
                      <Kv
                        rows={[
                          ['Client', selected.actor, true],
                          ['In this export', talker ? `${fmt(talker.n)} requests` : ''],
                          ['AI requests (all days)', campaign ? fmt(campaign.aiRequests) : ''],
                          ['Days', campaign?.days.join(', ')],
                          ['Ports', campaign?.ports.map(p => `:${p}`).join(' '), true],
                          ['Models', campaign?.models.slice(0, 5).join(', '), true],
                        ]}
                      />
                    </Box>
                    <button type="button" className={styles.primary} onClick={() => pickClient(selected.actor)}>
                      Filter to {selected.actor}
                    </button>
                  </>
                )}
              </div>
            </>
          )}
        </aside>
      </div>
    </div>
  )
}

function Payload({ event }: { event: TelemetryEvent }) {
  const parsed = event.body ? parseJson(event.body) : undefined
  const bytes = fmt(event.bytes || event.body.length)
  return (
    <>
      {event.promptPreview && (
        <Box title="Prompt" meta="user message" raw>
          <Code parts={[['', event.promptPreview]]} prose />
        </Box>
      )}
      {event.body &&
        (parsed !== undefined ? (
          <>
            {embeddedCode(parsed).map(([path, code]) => (
              <Box key={path} title="Embedded code" meta={path} raw>
                <Code parts={codeParts(code)} />
              </Box>
            ))}
            <Box title="Body" meta={`JSON · ${bytes} bytes`} raw>
              <Code parts={jsonParts(JSON.stringify(parsed, null, 2))} />
            </Box>
          </>
        ) : (
          <Box title="Body" meta={`${bytes} bytes`} raw>
            <Code parts={codeParts(event.body)} />
          </Box>
        ))}
    </>
  )
}

function Thread({ events, current, onSelect }: { events: TelemetryEvent[]; current: string; onSelect: (id: string) => void }) {
  return (
    <Box title="Thread" meta={`${events.length} requests · oldest first`}>
      <ol className={styles.thread}>
        {events.map((e, i) => {
          const cls = [e.id === current && styles.cur, e.engagement?.event === 'loot_issued' && styles.lootStep].filter(Boolean).join(' ')
          return (
            <li key={e.id} className={cls || undefined}>
              <button type="button" aria-current={e.id === current ? 'step' : undefined} onClick={() => onSelect(e.id)}>
                {i + 1}. {e.time.slice(11, 19)} · <span className={styles.ev}>{e.engagement?.event}</span>
                <span className={styles.rq}>
                  {e.method} {e.route} · {e.id}
                </span>
              </button>
            </li>
          )
        })}
      </ol>
    </Box>
  )
}
