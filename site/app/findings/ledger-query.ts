import type { TelemetryEvent } from './types'

type Field = { values: (e: TelemetryEvent) => string[]; exact: boolean }

// `field:value` filters. Exact fields match the whole value; the others match a substring.
const FIELDS: Record<string, Field> = {
  client: { values: e => [e.actor], exact: true },
  day: { values: e => [e.day], exact: true },
  status: { values: e => [String(e.status)], exact: true },
  method: { values: e => [e.method], exact: true },
  port: { values: e => [String(e.port)], exact: true },
  vector: { values: e => [e.vector], exact: true },
  threat: { values: e => e.threatTags ?? [], exact: true },
  has: {
    values: e =>
      [
        e.hasQuery && 'query',
        e.body && 'body',
        e.promptPreview && 'prompt',
        e.toolNames.length > 0 && 'tools',
        e.engagement && 'engagement',
        (e.threatTags?.length ?? 0) > 0 && 'threat',
      ].filter((v): v is string => typeof v === 'string'),
    exact: true,
  },
  path: { values: e => [e.rawPath], exact: false },
  model: { values: e => [e.model], exact: false },
  tool: { values: e => e.toolNames, exact: false },
  engagement: { values: e => (e.engagement ? [e.engagement.id] : []), exact: false },
  'engagement.event': { values: e => (e.engagement ? [e.engagement.event] : []), exact: true },
  'engagement.write': { values: e => (e.engagement?.response_write ? [e.engagement.response_write] : []), exact: true },
  'engagement.prerequisite': { values: e => (e.engagement?.prerequisite ? [e.engagement.prerequisite] : []), exact: true },
  'engagement.limited': { values: e => (e.engagement ? [String(e.engagement.state_limited)] : []), exact: true },
}
// Old links used actor:; it reads as client:.
const ALIASES: Record<string, string> = { actor: 'client' }

export type LedgerToken = { raw: string; field: string | null; value: string; neg: boolean }

const TOKEN = /(-?)((?:[\w.]+:)?(?:"[^"]*"|\S+))/g

export function parseLedgerQuery(query: string): LedgerToken[] {
  const tokens: LedgerToken[] = []
  for (const m of query.matchAll(TOKEN)) {
    const neg = m[1] === '-' && m[2] !== ''
    const body = m[2].toLowerCase()
    const sep = body.indexOf(':')
    const named = sep > 0 ? body.slice(0, sep) : ''
    const name = ALIASES[named] ?? named
    if (name && Object.hasOwn(FIELDS, name) && sep < body.length - 1) {
      tokens.push({ raw: m[0], field: name, value: body.slice(sep + 1).replace(/^"|"$/g, ''), neg })
    } else {
      const value = body.replace(/^"|"$/g, '')
      if (value) tokens.push({ raw: m[0], field: null, value, neg })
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
  const lower = token.toLowerCase()
  return parseLedgerQuery(query).some(t => t.raw.toLowerCase() === lower)
}

export function removeToken(query: string, token: string): string {
  const lower = token.toLowerCase()
  return parseLedgerQuery(query)
    .filter(t => t.raw.toLowerCase() !== lower)
    .map(t => t.raw)
    .join(' ')
}

export function toggleToken(query: string, token: string): string {
  return hasToken(query, token) ? removeToken(query, token) : `${query.trim()} ${token}`.trim()
}

// One value per field: drops other positive tokens on that field, or clears the field when the value is already set.
export function pickToken(query: string, field: string, value: string): string {
  const token = `${field}:${value}`
  const rest = parseLedgerQuery(query)
    .filter(t => t.neg || t.field !== field)
    .map(t => t.raw)
  return hasToken(query, token) ? rest.join(' ') : [...rest, token].join(' ')
}

// The value of a field when the query sets exactly one positive value for it.
export function singleValue(tokens: LedgerToken[], field: string): string | null {
  const values = tokens.filter(t => t.field === field && !t.neg).map(t => t.value)
  return values.length === 1 ? values[0] : null
}
