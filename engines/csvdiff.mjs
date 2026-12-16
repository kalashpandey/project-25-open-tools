// Local supplier export comparison. Header names are untrusted output.
// Counts are complete even if the bounded list of exceptions is truncated.
const bytes = s => new TextEncoder().encode(s).length
const invalid = /[\0\uFFFD\uD800-\uDFFF]/u
const badName = name => !name || name.length > 128 || /[\x00-\x1F\x7F]/.test(name) || invalid.test(name)

function* records(raw, side) {
  if (typeof raw !== 'string' || raw.length > 524288 || bytes(raw) > 524288 || invalid.test(raw))
    throw Error(side + ' must contain valid UTF-8 CSV up to 512 KiB.')
  const text = raw.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n')
  let row = 1, cols = [], value = '', quoted = false, closed = false
  const fail = message => { throw Error(side + ' record ' + row + ' — ' + message) }
  for (let i = 0; i <= text.length; i++) {
    const c = text[i] ?? '\n'
    if (quoted) {
      if (c !== '"') value += c
      else if (text[i+1] === '"') { value += '"'; i++ }
      else { quoted = false; closed = true }
    } else if (c === ',' || c === '\n') {
      // Ignore completely empty lines, but preserve their positions.
      if (c === '\n' && !closed && !cols.length && !value) { row++; continue }
      if (cols.length === 128) fail('More than 128 columns.')
      cols.push(value)
      value = ''
      closed = false
      if (c === '\n') {
        yield { row, cols }
        row++
        cols = []
      }
    } else if (closed) fail('Unexpected character after quoted field.')
    else if (c === '"') {
      if (value) fail('Unexpected quote.')
      quoted = true
    } else value += c
    if (value.length > 16384) fail('Field exceeds 16,384 characters.')
  }
  if (quoted) fail('Unclosed quoted field.')
}

function snapshot(raw, keys, side) {
  const rows = records(raw, side)
  const names = rows.next().value?.cols.map(s => s.trim())
  if (!names || names.some(badName) || new Set(names).size !== names.length)
    throw Error(side + ' needs unique, nonblank headers of up to 128 characters.')
  const indices = keys.map(name => names.indexOf(name))
  if (indices.includes(-1)) throw Error(side + ' is missing a selected key column.')
  const items = [], groups = new Map()
  for (const {row, cols} of rows) {
    if (items.length >= 20000) throw Error(side + ' exceeds 20,000 data records.')
    if (cols.length !== names.length) throw Error(side + ' record ' + row + ' has a different width from the header.')
    const parts = indices.map(i => cols[i].trim())
    // JSON encodes component boundaries even if a cell contains literal delimiters.
    const id = parts.includes('') ? '' : JSON.stringify(parts)
    items.push({row, cols, id})
    if (id) groups.set(id, (groups.get(id) || 0) + 1)
  }
  return {names, items, groups}
}

/**
 * Match trimmed case-sensitive keys. Preserve leading zeros. Compare other
 * cells as text after normalizing line endings. No inference of types.
 * One-based logical record numbers include the header and skipped blank lines.
 * A duplicate counts every row in a repeated group on its own side.
 * A single row opposite a repeated group is ambiguous. Neither is paired.
 */
export function compare(input) {
  const keys = [input?.key]
  if (input?.secondKey !== undefined) keys.push(input.secondKey)
  for (const [i,name] of keys.entries()) {
    if (typeof name !== 'string' || name.length > 128 || badName(name.trim()))
      throw Error('Choose nonblank key columns of up to 128 characters each.')
    keys[i] = name.trim()
  }
  if (keys[0] === keys[1]) throw Error('Choose two different key columns.')
  const a = snapshot(input.before, keys, 'Before')
  const b = snapshot(input.after, keys, 'After')
  const mapping = a.names.map(name => b.names.indexOf(name))
  if (a.names.length !== b.names.length || mapping.includes(-1))
    throw Error('Use the same column names in both files. Order can differ.')

  const counts = {before:a.items.length, after:b.items.length, added:0, removed:0,
    changed:0, unchanged:0, duplicate:0, blank:0, ambiguous:0}
  const events = []
  let truncated = false, remaining = 63 * 1024
  function emit(kind, details) {
    counts[kind]++
    if (truncated) return
    const event = {kind, ...details}
    remaining -= bytes(JSON.stringify(event)) + 1
    if (events.length >= 200 || remaining < 0) truncated = true
    else events.push(event)
  }
  function unmatched(item, own, other, side) {
    const id = item.id
    const kind = !id ? 'blank' : own.groups.get(id) > 1 ? 'duplicate'
      : other.groups.get(id) > 1 ? 'ambiguous' : null
    if (!kind) return false
    emit(kind, {[side]:item.row})
    return true
  }
  const paired = new Map()
  for (const item of a.items) {
    if (unmatched(item, a, b, 'beforeRow')) continue
    if (!b.groups.has(item.id)) emit('removed', {beforeRow:item.row})
    else paired.set(item.id, item)
  }
  for (const item of b.items) {
    if (unmatched(item, b, a, 'afterRow')) continue
    const old = paired.get(item.id)
    if (!old) emit('added', {afterRow:item.row})
    else {
      const columns = a.names.filter((name,i) => !keys.includes(name) && old.cols[i] !== item.cols[mapping[i]])
      if (columns.length) emit('changed', {beforeRow:old.row, afterRow:item.row, columns})
      else counts.unchanged++
    }
  }
  return {counts, events, truncated}
}
