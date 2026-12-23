import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import {checkHeaders} from './engines/headercheck.mjs'

const rawSample = [
  'HTTP/2 200',
  'Content-Type: text/html',
  'Strict-Transport-Security: max-age=3600',
  "Content-Security-Policy: default-src 'self' 'unsafe-inline'",
  'Access-Control-Allow-Origin: *',
  'Access-Control-Allow-Credentials: true',
  'X-Powered-By: SecretFramework/9.9',
  'Set-Cookie: sid=SENSITIVE_TOKEN_123; Path=/'
].join('\n')

const res = checkHeaders({headers: rawSample})
assert.deepEqual(res.counts, {
  headersParsed: 7,
  cookiesChecked: 1,
  missing: 3,
  weak: 2,
  corsRisk: 1,
  leaky: 1,
  cookieIssue: 1
})
assert.equal(res.truncated, false)
assert.doesNotMatch(JSON.stringify(res), /SENSITIVE_TOKEN_123|SecretFramework|unsafe-inline|text\/html/)
assert.ok(res.events.some(e => e.kind === 'cors_risk' && e.flags.includes('cors_wildcard_with_credentials')))
assert.ok(res.events.some(e => e.kind === 'cookie_issue' && e.flags.includes('cookie_missing_secure') && e.flags.includes('cookie_missing_httponly') && e.flags.includes('cookie_missing_samesite')))

// Hardened JSON header map passes cleanly
const strictJson = JSON.stringify({
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
  'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Set-Cookie': ['pref=1; Secure; HttpOnly; SameSite=Lax']
})
const clean = checkHeaders({headers: strictJson})
assert.deepEqual(clean.counts, {
  headersParsed: 5,
  cookiesChecked: 1,
  missing: 0,
  weak: 0,
  corsRisk: 0,
  leaky: 0,
  cookieIssue: 0
})
assert.equal(clean.events.length, 0)

// SameSite=None without Secure + invalid XCTO + wildcard CORS without credentials
const edgeJson = JSON.stringify({
  'X-Content-Type-Options': 'sniff',
  'Access-Control-Allow-Origin': '*',
  'Set-Cookie': 'auth=SECRET_COOKIE; HttpOnly; SameSite=None'
})
const edge = checkHeaders({headers: edgeJson})
assert.equal(edge.counts.weak, 1)
assert.equal(edge.counts.corsRisk, 1)
assert.equal(edge.counts.cookieIssue, 1)
assert.ok(edge.events.some(e => e.flags.includes('cookie_samesite_none_without_secure')))
assert.ok(edge.events.some(e => e.flags.includes('cors_wildcard_origin')))
assert.doesNotMatch(JSON.stringify(edge), /SECRET_COOKIE/)

// Truncation at 50 events
const manyCookies = Array.from({length: 55}, (_, i) => `Set-Cookie: c${i}=v${i}; Path=/`).join('\n')
const many = checkHeaders({headers: manyCookies})
assert.equal(many.events.length, 50)
assert.equal(many.truncated, true)
assert.equal(many.counts.cookieIssue, 55)

// Validation errors
assert.throws(() => checkHeaders({headers: ''}))
assert.throws(() => checkHeaders({headers: 'HTTP/1.1 200 OK'}))
assert.throws(() => checkHeaders({headers: 'Bad Header Name: value'}))
assert.throws(() => checkHeaders({headers: 'MissingColonLine'}))
assert.throws(() => checkHeaders({headers: '[]'}))

// CLI smoke test
const cli = spawnSync(process.execPath, ['cli.mjs', 'headercheck'], {
  cwd: new URL('.', import.meta.url),
  input: JSON.stringify({headers: rawSample}),
  encoding: 'utf8'
})
assert.equal(cli.status, 0, cli.stderr)
assert.deepEqual(JSON.parse(cli.stdout).counts, res.counts)
assert.doesNotMatch(cli.stdout + cli.stderr, /SENSITIVE_TOKEN_123|SecretFramework/)

console.log('PASS headercheck engine, raw/JSON parsing, cookie & CORS checks, redaction, truncation and CLI checks')
