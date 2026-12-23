// SPDX-License-Identifier: MIT
// Local HTTP security header & cookie hygiene checker. Processes exported raw
// HTTP headers or JSON header maps in memory and returns redacted counts,
// 1-based indices, and enum flags without echoing header values or cookies.
const bytes = s => new TextEncoder().encode(s).length
const invalid = /[\0\uFFFD\uD800-\uDFFF]/u
const headerNamePattern = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/
const maxBytes = 524288
const maxEntries = 500
const maxValueLen = 16384
const maxEvents = 50

const leakyHeaders = new Set([
  'server',
  'x-powered-by',
  'x-aspnet-version',
  'x-aspnetmvc-version'
])

function pushEntry(entries, name, value, line) {
  if (!headerNamePattern.test(name)) {
    throw Error('Invalid HTTP header name.')
  }
  if (typeof value !== 'string' || value.length > maxValueLen || invalid.test(value)) {
    throw Error('Header values must be valid UTF-8 strings up to 16,384 characters.')
  }
  if (entries.length >= maxEntries) {
    throw Error('Supply at most 500 header entries.')
  }
  entries.push({ name: name.toLowerCase(), value: value.trim(), line })
}

function parseHeaders(raw) {
  if (typeof raw !== 'string' || !raw.trim() || raw.length > maxBytes || bytes(raw) > maxBytes || invalid.test(raw)) {
    throw Error('Supply valid UTF-8 HTTP headers up to 512 KiB.')
  }
  const text = raw.replace(/^\uFEFF/, '').trim()
  const entries = []

  if (text.startsWith('{')) {
    const obj = JSON.parse(text)
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      throw Error('Expected a JSON object mapping header names to values.')
    }
    let idx = 0
    for (const [key, val] of Object.entries(obj)) {
      if (Array.isArray(val)) {
        for (const item of val) {
          idx++
          pushEntry(entries, key, item, idx)
        }
      } else {
        idx++
        pushEntry(entries, key, val, idx)
      }
    }
  } else {
    const lines = raw.replace(/^\uFEFF/, '').split(/\r?\n/)
    let sawStatusLine = false
    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i]
      if (!lineText.trim()) continue
      if (!sawStatusLine && !entries.length && /^HTTP\/\d(?:\.\d)?\s+\d{3}(?:\s.*)?$/i.test(lineText.trim())) {
        sawStatusLine = true
        continue
      }
      const colon = lineText.indexOf(':')
      if (colon <= 0) {
        throw Error('Expected Name: Value header lines.')
      }
      const name = lineText.slice(0, colon)
      const value = lineText.slice(colon + 1)
      pushEntry(entries, name, value, i + 1)
    }
  }

  if (!entries.length) {
    throw Error('Supply at least one HTTP header entry.')
  }
  return entries
}

function hasFrameAncestorsCsp(cspValue) {
  return /(?:^|;)\s*frame-ancestors\s+[^;]+/i.test(cspValue)
}

function hasUnsafeCsp(cspValue) {
  return /'(?:unsafe-inline|unsafe-eval)'/i.test(cspValue) ||
    /(?:^|;)\s*(?:default-src|script-src)\s+[^;]*(?:^|\s)\*(?:\s|;|$)/i.test(cspValue)
}

function checkCookie(value) {
  const parts = value.split(';').slice(1).map(p => p.trim().toLowerCase())
  const hasSecure = parts.includes('secure')
  const hasHttpOnly = parts.includes('httponly')
  const sameSitePart = parts.find(p => p.startsWith('samesite='))
  const sameSiteVal = sameSitePart ? sameSitePart.slice('samesite='.length).trim() : null
  const flags = []
  if (!hasSecure) flags.push('cookie_missing_secure')
  if (!hasHttpOnly) flags.push('cookie_missing_httponly')
  if (!sameSiteVal || !['strict', 'lax', 'none'].includes(sameSiteVal)) {
    flags.push('cookie_missing_samesite')
  } else if (sameSiteVal === 'none' && !hasSecure) {
    flags.push('cookie_samesite_none_without_secure')
  }
  return flags
}

/**
 * Audit exported HTTP response headers without exposing header values, cookies, or origins.
 * Accepts `{ headers }` where `headers` is raw HTTP header text or a JSON header map.
 */
export function checkHeaders(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw Error('Supply an object with a headers string.')
  }
  const entries = parseHeaders(input.headers)

  const counts = {
    headersParsed: entries.length,
    cookiesChecked: 0,
    missing: 0,
    weak: 0,
    corsRisk: 0,
    leaky: 0,
    cookieIssue: 0
  }
  const events = []
  let truncated = false
  const pushEvent = ev => {
    if (events.length < maxEvents) events.push(ev)
    else truncated = true
  }

  let hasHsts = false
  let hasCsp = false
  let hasXcto = false
  let hasReferrerPolicy = false
  let hasFrameProtection = false
  let corsWildcardLine = null
  let corsAllowCredentials = false

  for (const { name, value, line } of entries) {
    if (name === 'strict-transport-security') {
      hasHsts = true
      const m = /(?:^|;)\s*max-age\s*=\s*(\d+)/i.exec(value)
      if (!m || Number(m[1]) < 31536000) {
        counts.weak++
        pushEvent({ kind: 'weak_header', line, flags: ['weak_hsts_max_age'] })
      }
    } else if (name === 'content-security-policy') {
      hasCsp = true
      if (hasFrameAncestorsCsp(value)) hasFrameProtection = true
      if (hasUnsafeCsp(value)) {
        counts.weak++
        pushEvent({ kind: 'weak_header', line, flags: ['unsafe_csp_directive'] })
      }
    } else if (name === 'x-content-type-options') {
      hasXcto = true
      if (value.toLowerCase() !== 'nosniff') {
        counts.weak++
        pushEvent({ kind: 'weak_header', line, flags: ['invalid_xcto'] })
      }
    } else if (name === 'referrer-policy') {
      if (value) hasReferrerPolicy = true
    } else if (name === 'x-frame-options') {
      const norm = value.toLowerCase()
      if (norm === 'deny' || norm === 'sameorigin') {
        hasFrameProtection = true
      } else {
        hasFrameProtection = true
        counts.weak++
        pushEvent({ kind: 'weak_header', line, flags: ['weak_x_frame_options'] })
      }
    } else if (name === 'access-control-allow-origin') {
      if (value === '*') corsWildcardLine = line
    } else if (name === 'access-control-allow-credentials') {
      if (value.toLowerCase() === 'true') corsAllowCredentials = true
    } else if (leakyHeaders.has(name) && value) {
      counts.leaky++
      pushEvent({ kind: 'leaky_header', line, flags: ['leaky_server_header'] })
    } else if (name === 'set-cookie') {
      counts.cookiesChecked++
      const flags = checkCookie(value)
      if (flags.length) {
        counts.cookieIssue++
        pushEvent({ kind: 'cookie_issue', line, flags })
      }
    }
  }

  if (corsWildcardLine !== null) {
    counts.corsRisk++
    pushEvent({
      kind: 'cors_risk',
      line: corsWildcardLine,
      flags: [corsAllowCredentials ? 'cors_wildcard_with_credentials' : 'cors_wildcard_origin']
    })
  }

  const missingFlags = []
  if (!hasHsts) missingFlags.push('missing_hsts')
  if (!hasCsp) missingFlags.push('missing_csp')
  if (!hasXcto) missingFlags.push('missing_xcto')
  if (!hasFrameProtection) missingFlags.push('missing_frame_protection')
  if (!hasReferrerPolicy) missingFlags.push('missing_referrer_policy')

  for (const flag of missingFlags) {
    counts.missing++
    pushEvent({ kind: 'missing_header', flags: [flag] })
  }

  return { counts, events, truncated }
}
