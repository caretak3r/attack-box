'use client'

import { useEffect, useMemo, useRef, useState } from 'react'
import Link from 'next/link'
import { journeys } from '../journeys'
import styles from '../findings.module.css'

export type ArchiveDay = Readonly<{
  date: string
  count: number
  outside: number
  prompts: number
  through: string | null
}>

type SafeMethod = 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS' | 'CONNECT' | 'TRACE' | 'Other'
type BodyState = 'json-object' | 'json-array' | 'text' | 'not-json' | 'not-retained' | 'none' | 'withheld'
type JsonType = 'string' | 'number' | 'boolean' | 'null' | 'object' | 'array'

export type Record = Readonly<{
  id: number
  time: string | null
  origin: 'outside' | 'test' | 'unknown'
  method: SafeMethod
  route: string
  port: number
  status: number
  agent: string
  probe: string | null
  query: boolean
  capturedBytes: number
  bodyState: BodyState
  bodyTruncated: boolean
  fields: readonly (readonly [string, JsonType])[]
  prompt: Readonly<{ characters: number; text: string | null }> | null
}>

type DayPayload = Readonly<{
  date: string
  records: readonly Record[]
}>

type Filters = Readonly<{
  route: string
  agent: string
  origin: string
  prompt: 'any' | 'present' | 'absent'
  body: 'any' | 'present' | 'absent'
  search: string
}>

const PAGE_SIZE = 100
const EMPTY_FILTERS: Filters = { route: '', agent: '', origin: '', prompt: 'any', body: 'any', search: '' }
const EMPTY_RECORDS: readonly Record[] = []

function count(value: number): string {
  return value.toLocaleString('en-US')
}

function displayTime(time: string | null, full = false): string {
  if (!time) return 'Withheld'
  return `${full ? time.replace('T', ' ').slice(0, -1) : time.slice(11, -1)} UTC`
}

function bodyDescription(state: BodyState): string {
  switch (state) {
    case 'json-object': return 'A JSON object was retained. Only approved field names and value types are published.'
    case 'json-array': return 'A JSON array was retained. Its values are withheld.'
    case 'text': return 'Text was retained, but its wording is withheld.'
    case 'not-json': return 'A non-JSON body was retained, but its bytes are withheld.'
    case 'not-retained': return 'The body was not retained; its contents are unknown.'
    case 'none': return 'No request body was recorded.'
    case 'withheld': return 'Body metadata is withheld for this record.'
  }
}

function payloadForDay(value: unknown, day: string): value is DayPayload {
  return !!value && typeof value === 'object' && 'date' in value && value.date === day && 'records' in value && Array.isArray(value.records)
}


export function RequestLibrary({ days }: { days: readonly ArchiveDay[] }) {
  const fallbackDay = days.at(-1)?.date ?? ''
  const validDays = useMemo(() => new Set(days.map(day => day.date)), [days])
  const [selectedDay, setSelectedDay] = useState('')
  const [selectedRecord, setSelectedRecord] = useState<number | null>(null)
  const [payload, setPayload] = useState<DayPayload | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [filters, setFilters] = useState<Filters>(EMPTY_FILTERS)
  const [page, setPage] = useState(0)
  const detailRef = useRef<HTMLElement | null>(null)

  useEffect(() => {
    const sync = () => {
      const query = new URLSearchParams(window.location.search)
      const requestedDay = query.get('day')
      const record = Number(query.get('record'))
      setSelectedDay(requestedDay && validDays.has(requestedDay) ? requestedDay : fallbackDay)
      setSelectedRecord(Number.isSafeInteger(record) && record > 0 ? record : null)
    }
    sync()
    window.addEventListener('popstate', sync)
    return () => window.removeEventListener('popstate', sync)
  }, [fallbackDay, validDays])

  useEffect(() => {
    setPage(0)
    if (!selectedDay) {
      setPayload(null)
      return
    }

    const controller = new AbortController()
    setLoading(true)
    setError('')
    setPayload(null)
    fetch(`data/${encodeURIComponent(selectedDay)}.json`, { signal: controller.signal, credentials: 'same-origin' })
      .then(async response => {
        if (!response.ok) throw new Error(`The ${selectedDay} archive could not be loaded (${response.status}).`)
        const value: unknown = await response.json()
        if (!payloadForDay(value, selectedDay)) throw new Error(`The ${selectedDay} archive has an invalid public projection.`)
        return value
      })
      .then(value => setPayload(value))
      .catch(reason => {
        if (reason instanceof DOMException && reason.name === 'AbortError') return
        setError(reason instanceof Error ? reason.message : `The ${selectedDay} archive could not be loaded.`)
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [selectedDay])

  const selectedPayload = payload?.date === selectedDay ? payload : null
  const records = selectedPayload?.records ?? EMPTY_RECORDS
  const routes = useMemo(() => [...new Set(records.map(record => record.route).concat(filters.route || []))].sort(), [records, filters.route])
  const agents = useMemo(() => [...new Set(records.map(record => record.agent).concat(filters.agent || []))].sort(), [records, filters.agent])
  const origins = useMemo(() => [...new Set(records.map(record => record.origin))].sort(), [records])
  const filtered = useMemo(() => {
    const search = filters.search.trim().toLowerCase()
    return records.filter(record => {
      const hasBody = record.bodyState !== 'none' && record.bodyState !== 'withheld'
      const promptKnown = record.bodyState !== 'withheld'
      return (!filters.route || record.route === filters.route)
        && (!filters.agent || record.agent === filters.agent)
        && (!filters.origin || record.origin === filters.origin)
        && (filters.prompt === 'any' || (filters.prompt === 'present' ? record.prompt !== null : promptKnown && record.prompt === null))
        && (filters.body === 'any' || (filters.body === 'present' ? hasBody : record.bodyState === 'none'))
        && (!search || `${record.time ?? ''} ${record.method} ${record.route} ${record.probe ?? ''} ${record.agent} ${record.status} ${record.prompt?.text ?? ''}`.toLowerCase().includes(search))
    })
  }, [filters, records])

  const pageCount = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE))
  const safePage = Math.min(page, pageCount - 1)
  const pageRecords = filtered.slice(safePage * PAGE_SIZE, (safePage + 1) * PAGE_SIZE)
  const dayIndex = days.findIndex(day => day.date === selectedDay)
  const daySummary = days[dayIndex]
  const record = records.find(record => record.id === selectedRecord)
  useEffect(() => {
    if (record) detailRef.current?.focus()
  }, [record])
  const filteredIndex = filtered.findIndex(item => item.id === selectedRecord)
  const journey = filteredIndex < 0 ? records : filtered
  const recordIndex = filteredIndex < 0 ? records.findIndex(item => item.id === selectedRecord) : filteredIndex
  const total = days.reduce((sum, day) => sum + day.count, 0)
  const outside = days.reduce((sum, day) => sum + day.outside, 0)
  const prompts = days.reduce((sum, day) => sum + day.prompts, 0)

  const setUrl = (day: string, id: number | null) => {
    const url = new URL(window.location.href)
    url.searchParams.set('day', day)
    if (id === null) url.searchParams.delete('record')
    else url.searchParams.set('record', String(id))
    window.history.pushState(null, '', url)
    setSelectedDay(day)
    setSelectedRecord(id)
  }

  const chooseDay = (day: string) => setUrl(day, null)
  const chooseRecord = (id: number) => setUrl(selectedDay, id)
  const updateFilter = <K extends keyof Filters,>(name: K, value: Filters[K]) => {
    setFilters(current => ({ ...current, [name]: value }))
    setPage(0)
  }

  return (
    <div className={styles.container}>
      <header className={`${styles.bar} ${styles.libraryBar}`}>
        <h1>Public request library</h1>
        <nav aria-label="Findings"><Link className={styles.link} href="/findings/">← Findings archive</Link></nav>
        {days.length > 0 && <div className={styles.controls}>
          <button className={styles.button} disabled={dayIndex <= 0} onClick={() => chooseDay(days[dayIndex - 1].date)}>Previous date</button>
          <label className={styles.datePicker}>UTC date
            <select value={selectedDay} onChange={event => chooseDay(event.target.value)}>
              {days.map(day => <option key={day.date} value={day.date}>{day.date} · {count(day.count)}</option>)}
            </select>
          </label>
          <button className={styles.button} disabled={dayIndex < 0 || dayIndex >= days.length - 1} onClick={() => chooseDay(days[dayIndex + 1].date)}>Next date</button>
        </div>}
      </header>

      <main className={styles.main} data-pagefind-body>
        <section className={styles.scope} aria-labelledby="library-scope">
          <h2 id="library-scope">Archive coverage</h2>
          <p>Per-request public capture starts on November 25, 2026. The November 24 report has totals only. The library cannot reconstruct uncaptured requests or response bodies.</p>
          <p>Source addresses and unreviewed strings stay private. Client families are based on claimed User-Agents, not verified identities. A response status does not establish execution.</p>
        </section>

        <section className={styles.overview} aria-label="Archive totals">
          <dl className={styles.totals}>
            <div><dd>{count(total)}</dd><dt>Physical records indexed</dt></div>
            <div><dd>{count(outside)}</dd><dt>Outside records covered</dt></div>
            <div><dd>{count(prompts)}</dd><dt>Prompt markers</dt></div>
            <div><dd>{count(days.length)}</dd><dt>UTC capture days</dt></div>
          </dl>
        </section>

        <section className={styles.scope} aria-labelledby="reviewed-cases">
          <h2 id="reviewed-cases">Reviewed cross-day cases</h2>
          <p>These peer journeys remain available independently of the selected archive date.</p>
          <ul>
            {journeys.map(journey => <li key={journey.slug}><Link className={styles.link} href={`/findings/${journey.slug}/`}>{journey.title}</Link> — {journey.summary}</li>)}
          </ul>
        </section>

        {!days.length ? <p className={styles.notice}>No reviewed per-request snapshot is available in this build. Daily aggregate findings and the two reviewed case journeys remain available.</p> : <>
          <section className={styles.scope} aria-label="Selected date">
            <div className={styles.subject}>{selectedDay}</div>
            {daySummary && <div className={styles.facts}>{count(daySummary.count)} physical records · {count(daySummary.outside)} outside · {count(daySummary.prompts)} prompt markers · {daySummary.through ? `outside capture through ${displayTime(daySummary.through, true)}` : 'no outside capture time recorded'}</div>}
            <p><a className={styles.link} href="requests.zip" download>Download all generated request Markdown (.zip)</a></p>
          </section>

          <section aria-labelledby="library-filters">
            <h2 id="library-filters">Filter this date</h2>
            <div className={styles.filterGrid}>
              <label className={styles.archiveSearch}>Search public records<input type="search" value={filters.search} placeholder="UTC time, endpoint, status, or cleared wording" onChange={event => updateFilter('search', event.target.value)} /></label>
              <label>Endpoint<select value={filters.route} onChange={event => updateFilter('route', event.target.value)}><option value="">All endpoints</option>{routes.map(route => <option key={route}>{route}</option>)}</select></label>
              <label>Client family<select value={filters.agent} onChange={event => updateFilter('agent', event.target.value)}><option value="">All client families</option>{agents.map(agent => <option key={agent}>{agent}</option>)}</select></label>
              <label>Origin<select value={filters.origin} onChange={event => updateFilter('origin', event.target.value)}><option value="">All origins</option>{Array.from(new Set([...origins, ...(filters.origin ? [filters.origin] : [])])).sort().map(origin => <option key={origin}>{origin}</option>)}</select></label>
              <label>Prompt<select value={filters.prompt} onChange={event => updateFilter('prompt', event.target.value as Filters['prompt'])}><option value="any">Any prompt state</option><option value="present">Prompt marker present</option><option value="absent">No prompt marker</option></select></label>
              <label>Body<select value={filters.body} onChange={event => updateFilter('body', event.target.value as Filters['body'])}><option value="any">Any body state</option><option value="present">Body observed</option><option value="absent">No body recorded</option></select></label>
              <button className={styles.button} onClick={() => { setFilters(EMPTY_FILTERS); setPage(0) }}>Clear filters</button>
            </div>
          </section>

          {loading ? <p className={styles.notice} role="status">Loading the {selectedDay} projection…</p> : error ? <p className={styles.notice} role="alert">{error}</p> : selectedPayload && <div className={styles.libraryLayout}>
            <section className={styles.requestList} aria-labelledby="request-list">
              <h2 id="request-list">Requests · chronological UTC</h2>
              <p className={styles.hint}>{filtered.length ? `${count(safePage * PAGE_SIZE + 1)}–${count(Math.min((safePage + 1) * PAGE_SIZE, filtered.length))} of ${count(filtered.length)} matching records` : 'No records match these filters.'} At most {PAGE_SIZE} rows are shown at once.</p>
              {pageRecords.length > 0 && <div className={`${styles.scroll} ${styles.requestTable}`}><table><thead><tr><th>Time</th><th>Method</th><th>Endpoint</th><th>Port</th><th>Status</th><th>Origin</th><th>Client</th><th>Prompt</th></tr></thead><tbody>
                {pageRecords.map(item => {
                  const statusClass = item.status >= 200 && item.status < 300 ? styles.s2 : item.status >= 400 && item.status < 500 ? styles.s4 : item.status >= 500 ? styles.s5 : ''
                  return <tr key={item.id} className={selectedRecord === item.id ? styles.selected : ''}>
                    <td><a className={styles.link} href={`?day=${encodeURIComponent(selectedDay)}&record=${item.id}`} aria-current={selectedRecord === item.id ? 'true' : undefined} onClick={event => { if (!event.metaKey && !event.ctrlKey && !event.shiftKey && event.button === 0) { event.preventDefault(); chooseRecord(item.id) } }}>{displayTime(item.time)}</a></td>
                    <td><code>{item.method}</code></td><td>{item.route}</td><td className={styles.num}>{item.port || 'Unknown'}</td><td className={statusClass}>{item.status || 'Unknown'}</td><td>{item.origin}</td><td>{item.agent}</td><td>{item.prompt ? <strong className={styles.promptMark}>Prompt</strong> : item.bodyState === 'withheld' ? 'Withheld' : '—'}</td>
                  </tr>
                })}
              </tbody></table></div>}
              <nav className={styles.pager} aria-label="Request pages">
                <button className={styles.button} disabled={safePage === 0} onClick={() => setPage(safePage - 1)}>Previous page</button>
                <span>Page {safePage + 1} of {pageCount}</span>
                <button className={styles.button} disabled={safePage >= pageCount - 1} onClick={() => setPage(safePage + 1)}>Next page</button>
              </nav>
            </section>

            <section ref={detailRef} tabIndex={-1} id="record-detail" className={styles.requestDetail} aria-labelledby="request-detail-heading">
              <div className={styles.detailHeading}><h2 id="request-detail-heading">Request detail</h2>{selectedRecord && <button className={styles.button} onClick={() => setUrl(selectedDay, null)}>Close</button>}</div>
              {selectedRecord && !record ? <p role="alert">Record {selectedRecord} is not present in this date.</p> : record ? <>
                <p className={styles.subject}>Record {record.id} · {displayTime(record.time, true)}</p>
                <nav className={styles.pager} aria-label="Request detail navigation">
                  <button className={styles.button} disabled={recordIndex <= 0} onClick={() => chooseRecord(journey[recordIndex - 1].id)}>Previous request</button>
                  <button className={styles.button} disabled={recordIndex >= journey.length - 1} onClick={() => chooseRecord(journey[recordIndex + 1].id)}>Next request</button>
                </nav>
                <dl className={styles.detailList}>
                  <div><dt>Request</dt><dd><code>{record.method} {record.route}</code></dd></div>
                  <div><dt>Listener</dt><dd>{record.port || 'Unknown'}</dd></div>
                  <div><dt>Status</dt><dd>{record.status || 'Unknown'}</dd></div>
                  <div><dt>Origin</dt><dd>{record.origin}</dd></div>
                  <div><dt>Client family</dt><dd>{record.agent}</dd></div>
                  <div><dt>Query</dt><dd>{record.query ? 'Present; value withheld' : 'None recorded'}</dd></div>
                  <div><dt>Retained body</dt><dd>{record.bodyState === 'withheld' ? 'Withheld' : <>{count(record.capturedBytes)} bytes{record.bodyTruncated ? ' · truncated' : ''}</>}</dd></div>
                  {record.probe && <div><dt>Probe class</dt><dd>{record.probe}</dd></div>}
                </dl>
                <h3>Body projection</h3>
                <p>{bodyDescription(record.bodyState)}</p>
                {record.fields.length > 0 ? <ul className={styles.fieldList}>{record.fields.map(([name, type]) => <li key={`${name}:${type}`}><code>{name}</code> · {type}</li>)}</ul> : <p className={styles.hint}>No approved field projection is available.</p>}
                <h3>Prompt status</h3>
                {record.bodyState === 'withheld' ? <p>Prompt status withheld.</p> : record.bodyState === 'not-retained' ? <p>Unknown. There is no retained body to inspect.</p> : !record.prompt ? <p>No recognized prompt marker.</p> : <p>Prompt marker present · {count(record.prompt.characters)} characters. {record.prompt.text === null ? 'Wording withheld.' : <>Exact benign wording: <code className={styles.inertText}>{record.prompt.text}</code></>}</p>}
                <p><a className={styles.link} href={`requests/${selectedDay}/request-${String(record.id).padStart(6, '0')}.md`}>Open Markdown for this request</a></p>
              </> : <p className={styles.hint}>Open a request time to inspect its inert public projection.</p>}
            </section>
          </div>}
        </>}
      </main>
    </div>
  )
}
