'use client'

import { useEffect, useMemo, useState } from 'react'
import type { EngagementTimelineEvent, TelemetryEngagement } from './types'
import styles from './findings.module.css'

type Row = EngagementTimelineEvent & { engagement_id: string; state_limited: boolean; ts: number }

type Field = { get: (r: Row) => string | undefined; exact: boolean }

// A field filter is `name:value`. Exact fields match the whole value; the rest match a substring.
const FIELDS: Record<string, Field> = {
  engagement: { get: r => r.engagement_id, exact: false },
  event: { get: r => r.event, exact: true },
  write: { get: r => r.response_write, exact: true },
  prerequisite: { get: r => r.prerequisite, exact: true },
  port: { get: r => (r.port === undefined ? undefined : String(r.port)), exact: true },
  route: { get: r => r.route, exact: false },
  request: { get: r => r.request_id, exact: false },
  issued: { get: r => r.issued_request_id, exact: false },
  sha: { get: r => r.response_sha256, exact: false },
  peer_change: { get: r => (r.peer_change === undefined ? undefined : String(r.peer_change)), exact: true },
  limited: { get: r => String(r.state_limited), exact: true },
}
const FACETS = ['event', 'write', 'prerequisite', 'port', 'route', 'peer_change', 'limited']
const FACET_LABELS: Record<string, string> = {
  event: 'Event',
  write: 'Local write',
  prerequisite: 'Prerequisite',
  port: 'Port',
  route: 'Route',
  peer_change: 'Peer change',
  limited: 'State limited',
}
const RANGES = ['1h', '6h', '24h']
const UNIT_MS: Record<string, number> = { h: 3_600_000, d: 86_400_000 }
const PAGE = 100
const HIST_BUCKETS = 40

type Token =
  | { kind: 'field'; neg: boolean; field: string; value: string }
  | { kind: 'last'; ms: number }
  | { kind: 'text'; neg: boolean; value: string }

function parse(query: string): Token[] {
  const out: Token[] = []
  for (const raw of query.trim().toLowerCase().split(/\s+/)) {
    if (!raw) continue
    const neg = raw.startsWith('-') && raw.length > 1
    const body = neg ? raw.slice(1) : raw
    const last = !neg && /^last:(\d{1,4})([hd])$/.exec(body)
    if (last) {
      out.push({ kind: 'last', ms: Number(last[1]) * UNIT_MS[last[2]] })
      continue
    }
    const sep = body.indexOf(':')
    const field = sep > 0 ? body.slice(0, sep) : ''
    if (field && Object.hasOwn(FIELDS, field) && sep < body.length - 1) {
      out.push({ kind: 'field', neg, field, value: body.slice(sep + 1) })
    } else {
      out.push({ kind: 'text', neg, value: body })
    }
  }
  return out
}

function fieldHit(row: Row, t: { field: string; value: string }): boolean {
  const spec = FIELDS[t.field]
  const have = spec.get(row)?.toLowerCase()
  if (have === undefined) return false
  return spec.exact ? have === t.value : have.includes(t.value)
}

// skipField ignores positive filters on one field so facet counts show the alternatives to the current choice.
function matches(row: Row, tokens: Token[], newest: number, skipField?: string): boolean {
  const any = new Map<string, boolean>()
  let haystack: string | null = null
  for (const t of tokens) {
    if (t.kind === 'last') {
      if (row.ts < newest - t.ms) return false
    } else if (t.kind === 'field') {
      const hit = fieldHit(row, t)
      if (t.neg) {
        if (hit) return false
      } else if (t.field !== skipField) {
        any.set(t.field, (any.get(t.field) ?? false) || hit)
      }
    } else {
      haystack ??= Object.values(FIELDS)
        .map(f => f.get(row))
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
      if (haystack.includes(t.value) === t.neg) return false
    }
  }
  for (const ok of any.values()) if (!ok) return false
  return true
}

function sortRows(rows: Row[], asc: boolean): Row[] {
  const dir = asc ? 1 : -1
  return [...rows].sort((a, b) => dir * (a.ts - b.ts || a.time.localeCompare(b.time)))
}

function fmt(n: number): string {
  return n.toLocaleString('en-US')
}

type Props = {
  engagements: TelemetryEngagement[]
  observed: number
  limited: number
}

export function EngagementSearch({ engagements, observed, limited }: Props) {
  const [query, setQuery] = useState('')
  const [asc, setAsc] = useState(false)
  const [shown, setShown] = useState(PAGE)

  useEffect(() => {
    setQuery(new URLSearchParams(window.location.search).get('eq') ?? '')
  }, [])

  const update = (next: string) => {
    setQuery(next)
    setShown(PAGE)
    const url = new URL(window.location.href)
    if (next.trim()) url.searchParams.set('eq', next)
    else url.searchParams.delete('eq')
    if (url.href !== window.location.href) window.history.replaceState(null, '', url)
  }

  const rows = useMemo<Row[]>(
    () =>
      engagements.flatMap(e =>
        e.events.map(ev => ({ ...ev, engagement_id: e.engagement_id, state_limited: e.state_limited, ts: Date.parse(ev.time) })),
      ),
    [engagements],
  )
  const newest = useMemo(() => rows.reduce((m, r) => Math.max(m, r.ts), 0), [rows])
  const tokens = useMemo(() => parse(query), [query])
  const found = useMemo(() => sortRows(rows.filter(r => matches(r, tokens, newest)), asc), [rows, tokens, newest, asc])

  const facets = useMemo(
    () =>
      FACETS.map(field => {
        const counts = new Map<string, number>()
        for (const r of rows) {
          if (!matches(r, tokens, newest, field)) continue
          const v = FIELDS[field].get(r)
          if (v !== undefined) counts.set(v, (counts.get(v) ?? 0) + 1)
        }
        const values = [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        return { field, values: values.slice(0, 8), more: Math.max(0, values.length - 8) }
      }).filter(f => f.values.length > 0),
    [rows, tokens, newest],
  )

  const histogram = useMemo(() => {
    if (found.length === 0) return null
    const lo = Math.min(...found.map(r => r.ts))
    const hi = Math.max(...found.map(r => r.ts))
    const width = Math.max(1, (hi - lo) / HIST_BUCKETS)
    const bins = new Array<number>(HIST_BUCKETS).fill(0)
    for (const r of found) bins[Math.min(HIST_BUCKETS - 1, Math.floor((r.ts - lo) / width))] += 1
    return { lo, width, bins, max: Math.max(...bins) }
  }, [found])

  const has = (token: string) => query.toLowerCase().split(/\s+/).includes(token)
  const toggle = (token: string) => {
    const t = token.toLowerCase()
    update(
      has(t)
        ? query.split(/\s+/).filter(x => x && x.toLowerCase() !== t).join(' ')
        : `${query.trim()} ${token}`.trim(),
    )
  }
  const matchedEngagements = new Set(found.map(r => r.engagement_id)).size

  const download = () => {
    const lines = found.map(({ ts: _ts, ...r }) => JSON.stringify(r)).join('\n') + '\n'
    const url = URL.createObjectURL(new Blob([lines], { type: 'application/x-ndjson' }))
    const a = document.createElement('a')
    a.href = url
    a.download = 'engagement-events.jsonl'
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className={styles.tabPanel}>
      <div className={styles.engagementIntro}>
        <p>
          <strong>{fmt(observed)}</strong> outside engagements · <strong>{fmt(limited)}</strong> state-limited ·{' '}
          <strong>{fmt(rows.length)}</strong> events searchable
          {observed > engagements.length ? ` (${fmt(engagements.length)} newest engagements, 32 newest events each)` : ''}
        </p>
        <details>
          <summary>How to read these events</summary>
          <p>
            Events link synthetic loot issuance to later credential presentation. <code>complete_local_write</code> means
            the local writer accepted all offered bytes and started hashing before the first write call. It does not
            prove client receipt, reading, or SDK execution. <code>state_limited</code> means local evidence was
            incomplete; it never means abandonment.
          </p>
        </details>
      </div>

      <div className={styles.searchRow}>
        <input
          type="search"
          className={`${styles.searchInput} ${styles.eqSearch}`}
          placeholder="event:credential_presented port:3000 -limited:true last:6h  or any word…"
          value={query}
          onChange={e => update(e.target.value)}
          aria-label="Search engagement events"
          spellCheck={false}
        />
      </div>
      <p className={styles.eqHelp}>
        Fields: {Object.keys(FIELDS).join(' · ')}. Same field twice = OR; different fields = AND; prefix <code>-</code>{' '}
        to exclude; <code>last:1h</code> / <code>last:1d</code> counts back from the newest event; other words match any
        field.
      </p>

      <div className={styles.eqFacets} role="group" aria-label="Field filters">
        <div className={styles.eqFacetRow}>
          <span className={styles.filterLabel}>Time</span>
          {RANGES.map(r => (
            <button key={r} type="button" className={styles.pill} aria-pressed={has(`last:${r}`)} onClick={() => toggle(`last:${r}`)}>
              last {r}
            </button>
          ))}
        </div>
        {facets.map(f => (
          <div key={f.field} className={styles.eqFacetRow}>
            <span className={styles.filterLabel}>{FACET_LABELS[f.field]}</span>
            {f.values.map(([value, count]) => (
              <button
                key={value}
                type="button"
                className={styles.pill}
                aria-pressed={has(`${f.field}:${value}`)}
                onClick={() => toggle(`${f.field}:${value}`)}
              >
                {value} <span className={styles.eqCount}>{fmt(count)}</span>
              </button>
            ))}
            {f.more > 0 && <span className={styles.eqCount}>+{f.more} more: search it</span>}
          </div>
        ))}
      </div>

      <div className={styles.searchRow}>
        <span className={styles.mono}>
          {fmt(found.length)} of {fmt(rows.length)} events · {fmt(matchedEngagements)} engagements
        </span>
        <div style={{ display: 'flex', gap: 8 }}>
          {query.trim() && (
            <button type="button" className={styles.clearBtn} onClick={() => update('')}>
              Clear search
            </button>
          )}
          <button type="button" className={styles.ctrlBtn} onClick={() => setAsc(!asc)}>
            {asc ? 'Oldest first ↑' : 'Newest first ↓'}
          </button>
          <button type="button" className={styles.ctrlBtn} onClick={download} disabled={found.length === 0}>
            Download .jsonl ↓
          </button>
        </div>
      </div>

      {histogram && (
        <div
          className={styles.eqHist}
          role="img"
          aria-label={`Events over time, ${fmt(found.length)} matching, from ${new Date(histogram.lo).toISOString()}`}
        >
          {histogram.bins.map((n, i) => (
            <div
              key={i}
              className={styles.eqBar}
              style={{ height: `${n === 0 ? 0 : Math.max(6, (n / histogram.max) * 100)}%` }}
              title={`${fmt(n)} events · ${new Date(histogram.lo + i * histogram.width).toISOString()}`}
            />
          ))}
        </div>
      )}

      {found.length === 0 ? (
        <div className={styles.emptyState}>
          <h3>No events match</h3>
          <p>
            {rows.length === 0
              ? 'No valid outside engagement events are present. Legacy telemetry without engagement fields is supported.'
              : 'Remove a filter or clear the search.'}
          </p>
        </div>
      ) : (
        <div className={styles.tableWrap}>
          <table className={styles.eqTable}>
            <thead>
              <tr>
                <th>UTC Time</th>
                <th>Engagement</th>
                <th>Event</th>
                <th>Request ID</th>
                <th>Route</th>
                <th>Port</th>
                <th>Local write</th>
                <th>Response SHA-256</th>
                <th>Issued request ID</th>
                <th>Prerequisite</th>
                <th>Peer change</th>
                <th>Limited</th>
              </tr>
            </thead>
            <tbody>
              {found.slice(0, shown).map((r, i) => (
                <tr key={`${r.engagement_id}-${r.request_id ?? ''}-${r.time}-${i}`}>
                  <td className={styles.mono}>{r.time}</td>
                  <td className={styles.mono}>
                    <button
                      type="button"
                      className={styles.eqLink}
                      onClick={() => toggle(`engagement:${r.engagement_id}`)}
                      aria-pressed={has(`engagement:${r.engagement_id}`)}
                      title="Show only this engagement"
                    >
                      {r.engagement_id}
                    </button>
                  </td>
                  <td className={styles.mono}>{r.event}</td>
                  <td className={styles.mono}>{r.request_id ?? '—'}</td>
                  <td className={styles.mono}>{r.route ?? '—'}</td>
                  <td className={styles.mono}>{r.port === undefined ? '—' : `:${r.port}`}</td>
                  <td className={styles.mono}>{r.response_write ?? '—'}</td>
                  <td className={`${styles.mono} ${styles.hashCell}`}>{r.response_sha256 ?? '—'}</td>
                  <td className={styles.mono}>{r.issued_request_id ?? '—'}</td>
                  <td className={styles.mono}>{r.prerequisite ?? '—'}</td>
                  <td className={styles.mono}>{r.peer_change === undefined ? '—' : String(r.peer_change)}</td>
                  <td className={styles.mono}>{r.state_limited ? 'state_limited' : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {found.length > shown && (
        <p>
          <button type="button" className={styles.ctrlBtn} onClick={() => setShown(shown + PAGE)}>
            Show {fmt(Math.min(PAGE, found.length - shown))} more ({fmt(found.length - shown)} hidden)
          </button>
        </p>
      )}
    </div>
  )
}
