// SPDX-License-Identifier: MIT
// Local .env drift & hygiene checker. Values are compared in memory only and
// never included in results, errors, or exported summaries.
const bytes = s => new TextEncoder().encode(s).length
const invalid = /[\0\uFFFD\uD800-\uDFFF]/u
const keyPattern = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/
const maxBytes = 524288
const maxEntries = 5000
const maxValueLen = 16384
const maxEvents = 200
const maxEventBytes = 63 * 1024

const placeholderExact = /^(?:change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]*|todo|tbd|fixme|placeholder|example|sample|dummy|xxx+|<[^>]{1,64}>|\{\{[^}]{1,64}\}\})$/i
const placeholderToken = /(?:^|[\s/:=.,_-])(?:changeme|change_me|replace_me|your_[a-z0-9_]+|placeholder|todo_replace)(?:$|[\s/:=.,_-])/i
const testMode = /(?:^|[^a-z0-9])(?:sk|pk|rk|whsec)_test_/i
const liveMode = /(?:^|[^a-z0-9])(?:sk|pk|rk|whsec)_live_/i
const localUrl = /^https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::\d+)?(?:[/?#]|$)/i

function isPlaceholder(value) {
  const trimmed = value.trim()
  if (!trimmed) return false
  return placeholderExact.test(trimmed) || placeholderToken.test(trimmed)
}

function classifyMode(value) {
  const trimmed = value.trim()
  if (!trimmed) return 'none'
  if (testMode.test(trimmed)) return 'test'
  if (liveMode.test(trimmed)) return 'live'
  if (localUrl.test(trimmed)) return 'local'
  if (/^https?:\/\//i.test(trimmed)) return 'remote_url'
  return 'other'
}

function isModeMismatch(beforeMode, afterMode) {
  if ((beforeMode === 'test' && afterMode === 'live') ||
      (beforeMode === 'live' && afterMode === 'test')) return true
  if (beforeMode === 'remote_url' && afterMode === 'local') return true
  return false
}

// Parse .env text incrementally, preserving 1-based physical line numbers.
// Parser errors never echo key names or raw values.
export function parseEnv(raw, side = 'File') {
  if (typeof raw !== 'string' || raw.length > maxBytes || bytes(raw) > maxBytes || invalid.test(raw)) {
    throw Error(side + ' must contain valid UTF-8 .env text up to 512 KiB.')
  }
  const text = raw.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n')
  const items = []
  const groups = new Map()
  let i = 0
  let line = 1

  const fail = (at, message) => { throw Error(side + ' line ' + at + ' — ' + message) }
  const skipInlineSpace = () => { while (i < text.length && (text[i] === ' ' || text[i] === '\t')) i++ }
  const skipToLineEnd = () => {
    while (i < text.length && text[i] !== '\n') i++
    if (i < text.length) { i++; line++ }
  }

  while (i < text.length) {
    skipInlineSpace()
    if (i >= text.length) break
    if (text[i] === '\n') { i++; line++; continue }
    if (text[i] === '#') { skipToLineEnd(); continue }

    const startLine = line
    if (text.startsWith('export', i) && (text[i + 6] === ' ' || text[i + 6] === '\t')) {
      i += 6
      skipInlineSpace()
    }

    const keyStart = i
    while (i < text.length && text[i] !== '=' && text[i] !== '\n' && text[i] !== '#') i++
    if (i >= text.length || text[i] !== '=') fail(startLine, 'Expected KEY=VALUE syntax.')
    const key = text.slice(keyStart, i).trim()
    if (!keyPattern.test(key)) fail(startLine, 'Invalid key name. Use ASCII letters, digits, _, ., or - (1–128 chars).')
    i++ // consume '='
    skipInlineSpace()

    let value = ''
    let quoted = false
    const q = text[i]
    if (q === '"' || q === "'" || q === '`') {
      quoted = true
      i++
      while (i < text.length && text[i] !== q) {
        const ch = text[i]
        if (ch === '\n') line++
        if (q === '"' && ch === '\\' && i + 1 < text.length) {
          const next = text[i + 1]
          if (next === 'n') { value += '\n'; i += 2; continue }
          if (next === 'r') { value += '\r'; i += 2; continue }
          if (next === 't') { value += '\t'; i += 2; continue }
          if (next === '"' || next === '\\') { value += next; i += 2; continue }
          if (next === '\n') { line++; i += 2; continue }
        }
        value += ch
        i++
        if (value.length > maxValueLen) fail(startLine, 'Value exceeds 16,384 characters.')
      }
      if (i >= text.length || text[i] !== q) fail(startLine, 'Unclosed quoted value.')
      i++ // consume closing quote
      skipInlineSpace()
      if (i < text.length && text[i] !== '\n' && text[i] !== '#') {
        fail(startLine, 'Unexpected text after closing quote.')
      }
      if (i < text.length && text[i] === '#') skipToLineEnd()
      else if (i < text.length && text[i] === '\n') { i++; line++ }
    } else {
      const valStart = i
      while (i < text.length && text[i] !== '\n') {
        if (text[i] === '#' && i > valStart && (text[i - 1] === ' ' || text[i - 1] === '\t')) break
        i++
      }
      value = text.slice(valStart, i).trim()
      if (value.length > maxValueLen) fail(startLine, 'Value exceeds 16,384 characters.')
      if (i < text.length && text[i] === '#') skipToLineEnd()
      else if (i < text.length && text[i] === '\n') { i++; line++ }
    }

    if (items.length >= maxEntries) fail(startLine, 'Exceeds 5,000 entries.')
    const empty = value.trim() === ''
    const placeholder = !empty && isPlaceholder(value)
    const mode = classifyMode(value)
    const quotedWhitespace = quoted && value.length > 0 && value !== value.trim()
    items.push({ key, line: startLine, value, empty, placeholder, mode, quotedWhitespace })
    groups.set(key, (groups.get(key) || 0) + 1)
  }

  return { items, groups }
}

// Extract unique key names from a reference .env for the local browser picker.
export function extractEnvKeys(raw, side = 'Before') {
  const { items } = parseEnv(raw, side)
  return [...new Set(items.map(item => item.key))]
}

/**
 * Compare two .env snapshots without exposing values, prefixes, lengths, or hashes.
 * Returns complete counts and up to 200 prioritized events (63 KiB max).
 */
export function compareEnv(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw Error('Supply an object with before and after .env text.')
  }
  const a = parseEnv(input.before, 'Before')
  const b = parseEnv(input.after, 'After')

  const list = input.ignoreKeys === undefined ? [] : input.ignoreKeys
  if (!Array.isArray(list) || list.length > 128) {
    throw Error('Choose up to 128 keys to skip.')
  }
  const skip = new Set()
  for (const name of list) {
    if (typeof name !== 'string' || !keyPattern.test(name) || skip.has(name)) {
      throw Error('Skip only distinct valid key names.')
    }
    skip.add(name)
  }

  const counts = {
    before: a.items.length,
    after: b.items.length,
    missing: 0,
    extra: 0,
    changed: 0,
    unchanged: 0,
    duplicate: 0,
    ambiguous: 0,
    emptyAfter: 0,
    placeholderAfter: 0,
    modeMismatch: 0,
    quotedWhitespace: 0
  }
  if (skip.size) counts.ignored = 0

  const priority = []
  const secondary = []
  const ignoredEvents = []

  const beforeUnique = new Map()
  for (const item of a.items) {
    if (a.groups.get(item.key) > 1) {
      counts.duplicate++
      priority.push({ kind: 'duplicate', beforeLine: item.line, key: item.key })
      continue
    }
    if (b.groups.get(item.key) > 1) {
      counts.ambiguous++
      priority.push({ kind: 'ambiguous', beforeLine: item.line, key: item.key })
      continue
    }
    if (skip.has(item.key)) {
      counts.ignored++
      ignoredEvents.push({ kind: 'ignored', beforeLine: item.line, key: item.key })
      continue
    }
    if (!b.groups.has(item.key)) {
      counts.missing++
      priority.push({ kind: 'missing', beforeLine: item.line, key: item.key })
      continue
    }
    beforeUnique.set(item.key, item)
  }

  for (const item of b.items) {
    if (b.groups.get(item.key) > 1) {
      counts.duplicate++
      priority.push({ kind: 'duplicate', afterLine: item.line, key: item.key })
      continue
    }
    if (a.groups.get(item.key) > 1) {
      counts.ambiguous++
      priority.push({ kind: 'ambiguous', afterLine: item.line, key: item.key })
      continue
    }
    if (skip.has(item.key)) {
      if (!a.groups.has(item.key)) {
        counts.ignored++
        ignoredEvents.push({ kind: 'ignored', afterLine: item.line, key: item.key })
      }
      continue
    }

    const flags = []
    if (item.empty) { counts.emptyAfter++; flags.push('empty') }
    if (item.placeholder) { counts.placeholderAfter++; flags.push('placeholder') }
    if (item.quotedWhitespace) { counts.quotedWhitespace++; flags.push('quoted_whitespace') }

    const old = beforeUnique.get(item.key)
    if (!old) {
      counts.extra++
      const ev = { kind: 'extra', afterLine: item.line, key: item.key }
      if (flags.length) ev.flags = flags
      secondary.push(ev)
      continue
    }

    const mismatch = isModeMismatch(old.mode, item.mode)
    if (mismatch) { counts.modeMismatch++; flags.push('mode_mismatch') }

    if (old.value !== item.value) {
      counts.changed++
      const ev = { kind: 'changed', beforeLine: old.line, afterLine: item.line, key: item.key }
      if (flags.length) ev.flags = flags
      if (mismatch || flags.includes('empty') || flags.includes('placeholder') || flags.includes('quoted_whitespace')) {
        priority.push(ev)
      } else {
        secondary.push(ev)
      }
    } else {
      if (flags.length) {
        const ev = { kind: 'unchanged', beforeLine: old.line, afterLine: item.line, key: item.key, flags }
        priority.push(ev)
      }
      counts.unchanged++
    }
  }

  const ordered = [...priority, ...secondary, ...ignoredEvents]
  const events = []
  let truncated = false
  let remaining = maxEventBytes
  for (const ev of ordered) {
    if (truncated) break
    const size = bytes(JSON.stringify(ev)) + 1
    if (events.length >= maxEvents || remaining - size < 0) {
      truncated = true
      break
    }
    remaining -= size
    events.push(ev)
  }

  const result = { counts, events, truncated }
  if (skip.size) result.ignoredKeyCount = skip.size
  return result
}
