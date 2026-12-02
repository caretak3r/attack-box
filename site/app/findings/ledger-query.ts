import type { TelemetryEvent } from './types'

type Field = { values: (e: TelemetryEvent) => string[]; exact: boolean }

// `field:value` filters. Exact fields match the whole value; the others match a substring.
const FIELDS: Record<string, Field> = {
  status: { values: e => [String(e.status)], exact: true },
  method: { values: e => [e.method], exact: true },
  port: { values: e => [String(e.port)], exact: true },
  vector: { values: e => [e.vector], exact: true },
  actor: { values: e => [e.actor], exact: true },
  threat: { values: e => e.threatTags ?? [], exact: true },
  path: { values: e => [e.rawPath], exact: false },
  model: { values: e => [e.model], exact: false },
  tool: { values: e => e.toolNames, exact: false },
  engagement: { values: e => (e.engagement ? [e.engagement.id] : []), exact: false },
  'engagement.event': { values: e => (e.engagement ? [e.engagement.event] : []), exact: true },
  'engagement.write': { values: e => (e.engagement?.response_write ? [e.engagement.response_write] : []), exact: true },
  'engagement.prerequisite': { values: e => (e.engagement?.prerequisite ? [e.engagement.prerequisite] : []), exact: true },
  'engagement.limited': { values: e => (e.engagement ? [String(e.engagement.state_limited)] : []), exact: true },
}

export const LEDGER_FIELD_NAMES = Object.keys(FIELDS)

export const LEDGER_FACETS: [string, string][] = [
  ['status', 'Status'],
  ['method', 'Method'],
  ['engagement.event', 'Engagement event'],
  ['engagement.write', 'Local write'],
  ['engagement.prerequisite', 'Prerequisite'],
  ['engagement.limited', 'State limited'],
]

export type LedgerToken = { field: string | null; value: string; neg: boolean }

const TOKEN = /(-?)("[^"]*"|\S+)/g

export function parseLedgerQuery(query: string): LedgerToken[] {
  const tokens: LedgerToken[] = []
  for (const m of query.toLowerCase().matchAll(TOKEN)) {
    const neg = m[1] === '-'
    const body = m[2]
    const sep = body.indexOf(':')
    const name = sep > 0 ? body.slice(0, sep) : ''
    if (name && Object.hasOwn(FIELDS, name) && sep < body.length - 1) {
      tokens.push({ field: name, value: body.slice(sep + 1).replace(/^"|"$/g, ''), neg })
    } else {
      const value = body.replace(/^"|"$/g, '')
      if (value) tokens.push({ field: null, value, neg })
    }
  }
  return tokens
}

function fieldHit(e: TelemetryEvent, field: string, value: string): boolean {
  const spec = FIELDS[field]
  return spec.values(e).some(v => (spec.exact ? v.toLowerCase() === value : v.toLowerCase().includes(value)))
}

function textHaystack(e: TelemetryEvent): string {
  return `${e.actor} ${e.persona} :${e.port} ${e.rawPath} ${e.model} ${e.toolNames.join(' ')} ${e.mcpMethod} ${(e.threatTags ?? []).join(' ')} ${e.promptPreview} ${e.body} ${e.signature} ${e.engagement?.id ?? ''}`.toLowerCase()
}

// skipField ignores positive filters on one field, so facet counts show the alternatives to the current choice.
export function ledgerMatches(e: TelemetryEvent, tokens: LedgerToken[], skipField?: string): boolean {
  const anyOf = new Map<string, boolean>()
  let hay: string | null = null
  for (const t of tokens) {
    if (t.field === null) {
      hay ??= textHaystack(e)
      if (hay.includes(t.value) === t.neg) return false
    } else if (t.neg) {
      if (fieldHit(e, t.field, t.value)) return false
    } else if (t.field !== skipField) {
      anyOf.set(t.field, (anyOf.get(t.field) ?? false) || fieldHit(e, t.field, t.value))
    }
  }
  for (const ok of anyOf.values()) if (!ok) return false
  return true
}

export function ledgerFacetValues(e: TelemetryEvent, field: string): string[] {
  return FIELDS[field].values(e)
}

export function hasToken(query: string, token: string): boolean {
  return query.toLowerCase().split(/\s+/).includes(token.toLowerCase())
}

export function toggleToken(query: string, token: string): string {
  const lower = token.toLowerCase()
  return hasToken(query, token)
    ? query.split(/\s+/).filter(x => x && x.toLowerCase() !== lower).join(' ')
    : `${query.trim()} ${token}`.trim()
}
