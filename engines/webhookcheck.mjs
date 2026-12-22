// SPDX-License-Identifier: MIT
// Local webhook delivery log checker. Inspects exported JSON arrays or NDJSON
// in memory and returns redacted counts and record indices only.
const bytes = s => new TextEncoder().encode(s).length
const invalid = /[\0\uFFFD\uD800-\uDFFF]/u
const maxBytes = 524288
const maxEntries = 5000
const maxEvents = 50
const defaultLatencyMs = 5000

function parseEntries(raw) {
  if (typeof raw !== 'string' || !raw.trim() || raw.length > maxBytes || bytes(raw) > maxBytes || invalid.test(raw)) {
    throw Error('Supply valid UTF-8 webhook logs up to 512 KiB.')
  }
  const text = raw.replace(/^\uFEFF/, '').trim()
  let rows
  if (text.startsWith('[')) {
    rows = JSON.parse(text)
    if (!Array.isArray(rows)) throw Error('Expected a JSON array of delivery records.')
  } else {
    rows = text.split(/\r?\n/).filter(line => line.trim()).map(line => JSON.parse(line))
  }
  if (!rows.length || rows.length > maxEntries) {
    throw Error('Supply between 1 and 5,000 delivery records.')
  }
  return rows
}

/**
 * Audit webhook delivery logs without exposing event IDs, URLs, headers, or payloads.
 * Accepts `{ logs, maxLatencyMs? }` where `logs` is a JSON array or NDJSON string.
 */
export function checkWebhooks(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw Error('Supply an object with a logs string.')
  }
  const threshold = input.maxLatencyMs === undefined ? defaultLatencyMs : Number(input.maxLatencyMs)
  if (!Number.isFinite(threshold) || threshold < 1 || threshold > 300000) {
    throw Error('maxLatencyMs must be a number between 1 and 300000.')
  }

  const rows = parseEntries(input.logs)
  const counts = {
    total: rows.length,
    succeeded: 0,
    failed: 0,
    missingField: 0,
    duplicateDelivery: 0,
    unresolvedFailure: 0,
    slow: 0
  }

  const byEvent = new Map()
  const events = []
  let truncated = false
  const pushEvent = ev => {
    if (events.length < maxEvents) events.push(ev)
    else truncated = true
  }

  for (let i = 0; i < rows.length; i++) {
    const row = rows[i]
    const index = i + 1
    if (!row || typeof row !== 'object' || Array.isArray(row)) {
      counts.missingField++
      pushEvent({ kind: 'invalid_record', index })
      continue
    }

    const eventId = typeof row.event_id === 'string' && row.event_id.trim() ? row.event_id.trim() : null
    const status = Number.isInteger(row.status) && row.status >= 100 && row.status <= 599 ? row.status : null
    const latency = row.latency_ms === undefined ? null : (typeof row.latency_ms === 'number' && Number.isFinite(row.latency_ms) && row.latency_ms >= 0 ? row.latency_ms : null)
    const flags = []

    if (!eventId || status === null) {
      counts.missingField++
      flags.push(!eventId ? 'missing_event_id' : 'missing_status')
      pushEvent({ kind: 'missing_field', index, flags })
      continue
    }

    const ok = status >= 200 && status < 300
    if (ok) counts.succeeded++
    else counts.failed++

    const isSlow = latency !== null && latency > threshold
    if (isSlow) {
      counts.slow++
      flags.push('slow')
    }

    const seen = byEvent.get(eventId)
    if (!seen) {
      byEvent.set(eventId, { ok, failed: !ok, count: 1, firstFailedIndex: ok ? null : index })
    } else {
      seen.count++
      if (ok && seen.ok) {
        counts.duplicateDelivery++
        flags.push('duplicate_success')
      }
      if (ok) seen.ok = true
      else {
        seen.failed = true
        if (seen.firstFailedIndex === null) seen.firstFailedIndex = index
      }
    }

    if (!ok || flags.length) {
      const ev = { kind: ok ? 'warning' : 'failed', index, status }
      if (latency !== null) ev.latency_ms = latency
      if (flags.length) ev.flags = flags
      pushEvent(ev)
    }
  }

  for (const state of byEvent.values()) {
    if (state.failed && !state.ok) {
      counts.unresolvedFailure++
      pushEvent({ kind: 'unresolved_failure', index: state.firstFailedIndex })
    }
  }

  return { counts, events, truncated, maxLatencyMs: threshold }
}
