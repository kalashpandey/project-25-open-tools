// SPDX-License-Identifier: MIT
// Local cron schedule & crontab hygiene checker. Validates exported crontab
// text or JSON schedule arrays in memory and returns redacted counts, 1-based
// indices/lines, and enum flags without echoing expressions or commands.
const bytes = s => new TextEncoder().encode(s).length
const invalid = /[\0\uFFFD\uD800-\uDFFF]/u
const maxBytes = 524288
const maxLines = 20000
const maxJobs = 5000
const maxEvents = 50

const monthNames = {
  jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6,
  jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12
}
const dowNames = {
  sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6
}
const monthMaxDays = [0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]

const macros = {
  '@yearly': ['0', '0', '1', '1', '*'],
  '@annually': ['0', '0', '1', '1', '*'],
  '@monthly': ['0', '0', '1', '*', '*'],
  '@weekly': ['0', '0', '*', '*', '0'],
  '@daily': ['0', '0', '*', '*', '*'],
  '@midnight': ['0', '0', '*', '*', '*'],
  '@hourly': ['0', '*', '*', '*', '*']
}

const envLineRe = /^[A-Za-z_][A-Za-z0-9_]*\s*=/
const pipeToShellRe = /\b(?:curl|wget)\b[^|\n]*\|\s*(?:\/usr\/bin\/|\/bin\/)?(?:ba|z|da|k)?sh\b/i
const destructiveRmRe = /\brm\s+(?:-[A-Za-z]*r[A-Za-z]*f|-[A-Za-z]*f[A-Za-z]*r|--recursive\s+--force|--force\s+--recursive)\b/i
const credUriRe = /\bhttps?:\/\/([^\s/:@]{1,64}):([^\s/@]{1,128})@[^\s/]+/gi
const inlineCredRe = /(?:^|\s)(?:[A-Za-z0-9_-]*_)?(?:password|passwd|pwd|secret|api_?key|access_?key|token)\s*=\s*(['"]?)([^\s'"]{6,})\1/gi
const placeholderRe = /^(?:changeme|change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]*|placeholder|example|todo|tbd|fixme|redacted|\[redacted\]|\*{3,}|x{4,}|<[^>]{1,64}>|\$\{[^}]{1,64}\}?|\{\{[^}]{1,64}\}?\}?)$/i

function isPlaceholder(value) {
  const trimmed = value.trim()
  return !trimmed || placeholderRe.test(trimmed)
}

function parseAtom(token, names) {
  if (/^\d+$/.test(token)) return Number(token)
  if (names) {
    const mapped = names[token.toLowerCase()]
    if (mapped !== undefined) return mapped
  }
  return NaN
}

function parseField(raw, min, max, names, isDow = false) {
  if (typeof raw !== 'string' || !raw) return { error: 'invalid_syntax' }
  const segments = raw.split(',')
  if (segments.some(s => !s)) return { error: 'invalid_syntax' }

  const values = new Set()
  for (const seg of segments) {
    const slashParts = seg.split('/')
    if (slashParts.length > 2) return { error: 'invalid_syntax' }
    const [rangePart, stepPart] = slashParts

    let step = 1
    if (stepPart !== undefined) {
      if (!/^\d+$/.test(stepPart)) return { error: 'invalid_syntax' }
      step = Number(stepPart)
      if (step < 1 || step > max - min + 1) return { error: 'out_of_range' }
    }

    let start
    let end
    if (rangePart === '*') {
      start = min
      end = max
    } else if (rangePart.includes('-')) {
      const bounds = rangePart.split('-')
      if (bounds.length !== 2 || !bounds[0] || !bounds[1]) return { error: 'invalid_syntax' }
      start = parseAtom(bounds[0], names)
      end = parseAtom(bounds[1], names)
      if (Number.isNaN(start) || Number.isNaN(end)) return { error: 'invalid_syntax' }
      if (start < min || end > max || start > end) return { error: 'out_of_range' }
    } else {
      const val = parseAtom(rangePart, names)
      if (Number.isNaN(val)) return { error: 'invalid_syntax' }
      if (val < min || val > max) return { error: 'out_of_range' }
      start = val
      end = stepPart !== undefined ? max : val
    }

    for (let v = start; v <= end; v += step) {
      values.add(isDow && v === 7 ? 0 : v)
    }
  }

  return { values }
}

function parseRawSchedule(raw) {
  const lines = raw.replace(/^\uFEFF/, '').split(/\r?\n/)
  if (lines.length > maxLines) {
    throw Error('Supply at most 20,000 lines.')
  }
  const jobs = []
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim()
    if (!trimmed || trimmed.startsWith('#') || envLineRe.test(trimmed)) continue
    if (jobs.length >= maxJobs) throw Error('Supply at most 5,000 cron jobs.')

    const line = i + 1
    if (trimmed.startsWith('@')) {
      const m = trimmed.match(/^(@[A-Za-z]+)(?:\s+([\s\S]*))?$/)
      if (!m) {
        jobs.push({ line, error: 'invalid_syntax' })
        continue
      }
      const macro = m[1].toLowerCase()
      const command = (m[2] || '').trim()
      if (macro !== '@reboot' && !macros[macro]) {
        jobs.push({ line, error: 'invalid_syntax' })
        continue
      }
      if (!command) {
        jobs.push({ line, error: 'missing_command' })
        continue
      }
      jobs.push({ line, macro, fields: macros[macro] || null, command })
    } else {
      const m = trimmed.match(/^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+([\s\S]*))?$/)
      if (!m) {
        jobs.push({ line, error: 'invalid_syntax' })
        continue
      }
      const command = (m[6] || '').trim()
      if (!command) {
        jobs.push({ line, error: 'missing_command' })
        continue
      }
      jobs.push({ line, fields: m.slice(1, 6), command })
    }
  }
  if (!jobs.length) throw Error('Supply at least one cron job entry.')
  return { linesChecked: lines.length, jobs }
}

function parseJsonSchedule(raw) {
  const text = raw.replace(/^\uFEFF/, '').trim()
  const arr = JSON.parse(text)
  if (!Array.isArray(arr) || !arr.length || arr.length > maxJobs) {
    throw Error('Supply a JSON array of 1 to 5,000 cron entries.')
  }
  const jobs = arr.map((item, idx) => {
    const line = idx + 1
    let expr = null
    let command = ''
    if (typeof item === 'string') {
      expr = item.trim()
    } else if (item && typeof item === 'object' && !Array.isArray(item) && typeof item.expression === 'string') {
      expr = item.expression.trim()
      if (item.command !== undefined) {
        if (typeof item.command !== 'string') return { line, error: 'invalid_syntax' }
        command = item.command.trim()
      }
    } else {
      return { line, error: 'invalid_syntax' }
    }

    if (!expr) return { line, error: 'invalid_syntax' }
    if (expr.startsWith('@')) {
      const macro = expr.toLowerCase()
      if (macro !== '@reboot' && !macros[macro]) return { line, error: 'invalid_syntax' }
      return { line, macro, fields: macros[macro] || null, command }
    }
    const parts = expr.split(/\s+/)
    if (parts.length !== 5) return { line, error: 'invalid_syntax' }
    return { line, fields: parts, command }
  })
  return { linesChecked: arr.length, jobs }
}

function checkCommandRisks(command) {
  if (!command) return []
  const flags = []
  if (pipeToShellRe.test(command)) flags.push('pipe_to_shell')
  if (destructiveRmRe.test(command)) flags.push('destructive_rm')

  let hasInlineCred = false
  for (const m of command.matchAll(credUriRe)) {
    if (!isPlaceholder(m[1]) && !isPlaceholder(m[2])) {
      hasInlineCred = true
      break
    }
  }
  if (!hasInlineCred) {
    for (const m of command.matchAll(inlineCredRe)) {
      if (!isPlaceholder(m[2])) {
        hasInlineCred = true
        break
      }
    }
  }
  if (hasInlineCred) flags.push('inline_credential')
  return flags
}

function hasValidCalendarDay(domSet, monthSet) {
  for (const m of monthSet) {
    const limit = monthMaxDays[m]
    for (const d of domSet) {
      if (d <= limit) return true
    }
  }
  return false
}

/**
 * Audit exported crontab text or JSON schedule arrays locally without echoing
 * expressions, commands, comments, or credentials. Accepts `{ schedule }`.
 */
export function checkCron(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw Error('Supply an object with a schedule string.')
  }
  const raw = input.schedule
  if (typeof raw !== 'string' || !raw.trim() || raw.length > maxBytes || bytes(raw) > maxBytes || invalid.test(raw)) {
    throw Error('Supply valid UTF-8 schedule text up to 512 KiB.')
  }

  const trimmed = raw.replace(/^\uFEFF/, '').trim()
  const { linesChecked, jobs } = trimmed.startsWith('[') ? parseJsonSchedule(raw) : parseRawSchedule(raw)

  const counts = {
    linesChecked,
    jobsParsed: jobs.length,
    valid: 0,
    invalid: 0,
    warnings: 0,
    duplicates: 0,
    highFrequency: 0,
    wildcardMinutePitfall: 0,
    impossibleDate: 0,
    riskyCommand: 0
  }

  const seenSchedules = new Set()
  const events = []
  let truncated = false
  const pushEvent = ev => {
    if (events.length < maxEvents) events.push(ev)
    else truncated = true
  }

  for (const job of jobs) {
    if (job.error) {
      counts.invalid++
      pushEvent({ kind: 'invalid_job', line: job.line, flags: [job.error] })
      continue
    }

    let scheduleKey = null
    const scheduleFlags = []

    if (job.macro === '@reboot') {
      scheduleKey = '@reboot'
    } else {
      const [mRaw, hRaw, domRaw, monRaw, dowRaw] = job.fields
      const parsed = [
        parseField(mRaw, 0, 59, null),
        parseField(hRaw, 0, 23, null),
        parseField(domRaw, 1, 31, null),
        parseField(monRaw, 1, 12, monthNames),
        parseField(dowRaw, 0, 7, dowNames, true)
      ]
      const fieldError = parsed.find(p => p.error)?.error
      if (fieldError) {
        counts.invalid++
        pushEvent({ kind: 'invalid_job', line: job.line, flags: [fieldError] })
        continue
      }

      const [minSet, hourSet, domSet, monSet, dowSet] = parsed.map(p => p.values)

      if (!hasValidCalendarDay(domSet, monSet)) {
        counts.impossibleDate++
        scheduleFlags.push('impossible_date')
      }

      const isWildcardMinWithFixedHour = minSet.size === 60 && hourSet.size < 24
      if (isWildcardMinWithFixedHour) {
        counts.wildcardMinutePitfall++
        scheduleFlags.push('wildcard_minute_with_hour')
      } else if (minSet.size > 12) {
        counts.highFrequency++
        scheduleFlags.push('high_frequency')
      }

      scheduleKey = [minSet, hourSet, domSet, monSet, dowSet]
        .map(set => Array.from(set).sort((a, b) => a - b).join(','))
        .join('|')
    }

    counts.valid++

    if (seenSchedules.has(scheduleKey)) {
      counts.duplicates++
      scheduleFlags.push('duplicate_schedule')
    } else {
      seenSchedules.add(scheduleKey)
    }

    const commandFlags = checkCommandRisks(job.command)
    if (commandFlags.length) counts.riskyCommand++

    const allFlags = [...scheduleFlags, ...commandFlags]
    if (allFlags.length) {
      counts.warnings++
      pushEvent({
        kind: scheduleFlags.length ? 'schedule_warning' : 'command_risk',
        line: job.line,
        flags: allFlags
      })
    }
  }

  return { counts, events, truncated }
}
