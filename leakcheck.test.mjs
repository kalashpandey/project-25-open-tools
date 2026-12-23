import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import {checkLeaks} from './engines/leakcheck.mjs'

const synAws = 'AKIA' + 'IOSFODNN7EXAMPL1'
const synGhp = 'ghp_' + 'a1b2c3d4e5f6g7h8i9j0k1l2'
const synStripe = 'sk_live_' + '9876543210abcdef1234'
const synPem = '-----BEGIN ' + 'RSA PRIVATE KEY-----'
const synJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.demo_sig_1234'

const noisyLog = [
  '\uFEFF# Clean comment line',
  'OK: connected to https://example.invalid/health',
  `AWS_ACCESS_KEY_ID=${synAws}`,
  `GITHUB_TOKEN=${synGhp}`,
  `STRIPE_SECRET=${synStripe}`,
  synPem,
  'Authorization: Bearer REAL_SECRET_BEARER_999',
  'DATABASE_URL=postgres://svc_acct:REAL_DB_PASS@db.example.invalid:5432/app',
  `session=${synJwt}`,
  '{"api_key": "REAL_INLINE_SECRET_VALUE"}',
  'PASSWORD=changeme',
  'API_KEY=[REDACTED]',
  'Authorization: Bearer <token>',
  'DATABASE_URL=postgres://localhost:5432/app',
  'WEBHOOK_SECRET=${WEBHOOK_SECRET}'
].join('\r\n')

const res = checkLeaks({text: noisyLog})
assert.deepEqual(res.counts, {
  linesChecked: 15,
  flaggedLines: 8,
  findings: 9,
  providerKey: 3,
  privateKey: 1,
  authHeader: 1,
  credentialUri: 1,
  jwt: 1,
  inlineSecret: 2
})
assert.equal(res.truncated, false)
assert.equal(res.events.length, 8)
assert.doesNotMatch(
  JSON.stringify(res),
  new RegExp(`${synAws}|${synGhp}|${synStripe}|PRIVATE KEY|REAL_SECRET_BEARER_999|REAL_DB_PASS|svc_acct|REAL_INLINE_SECRET_VALUE|eyJhbGci|DATABASE_URL|Authorization`)
)

assert.deepEqual(res.events[0], {kind: 'leak_detected', line: 3, flags: ['provider_key']})
assert.deepEqual(res.events[2], {kind: 'leak_detected', line: 5, flags: ['provider_key', 'inline_secret']})
assert.deepEqual(res.events[3], {kind: 'leak_detected', line: 6, flags: ['private_key_block']})
assert.deepEqual(res.events[4], {kind: 'leak_detected', line: 7, flags: ['auth_header']})
assert.deepEqual(res.events[5], {kind: 'leak_detected', line: 8, flags: ['credential_uri']})
assert.deepEqual(res.events[6], {kind: 'leak_detected', line: 9, flags: ['jwt_token']})
assert.deepEqual(res.events[7], {kind: 'leak_detected', line: 10, flags: ['inline_secret']})

// Clean / placeholder-only input passes with zero findings
const clean = checkLeaks({
  text: [
    'APP_ENV=production',
    'DATABASE_URL=postgres://localhost:5432/app',
    'API_KEY=your_api_key_here',
    'SECRET=********',
    'TOKEN=${AUTH_TOKEN}',
    'AUTH="Authorization: Bearer <token>"',
    'DB="postgres://user:${DB_PASS}@db.example.invalid/app"'
  ].join('\n')
})
assert.equal(clean.counts.flaggedLines, 0)
assert.equal(clean.counts.findings, 0)
assert.equal(clean.events.length, 0)

// Truncation at 50 events while preserving exact counts
const many = Array.from({length: 55}, (_, i) => `password=secret_value_${i}_abcdef`).join('\n')
const truncatedRes = checkLeaks({text: many})
assert.equal(truncatedRes.events.length, 50)
assert.equal(truncatedRes.truncated, true)
assert.equal(truncatedRes.counts.flaggedLines, 55)
assert.equal(truncatedRes.counts.inlineSecret, 55)

// Input validation errors never echo text
for (const bad of ['', '   \n', 'x\0y', 'x\uFFFDy', 'x\uD800y', 'a'.repeat(524289), Array(20001).fill('ok').join('\n')]) {
  assert.throws(() => checkLeaks({text: bad}), err => {
    assert.doesNotMatch(err.message, /ok|x\0|a{10}/)
    return true
  })
}
assert.throws(() => checkLeaks(null))
assert.throws(() => checkLeaks([]))

// CLI smoke test
const cli = spawnSync(process.execPath, ['cli.mjs', 'leakcheck'], {
  cwd: new URL('.', import.meta.url),
  input: JSON.stringify({text: noisyLog}),
  encoding: 'utf8'
})
assert.equal(cli.status, 0, cli.stderr)
assert.deepEqual(JSON.parse(cli.stdout), res)
assert.doesNotMatch(cli.stdout + cli.stderr, /REAL_SECRET_BEARER_999|REAL_DB_PASS|REAL_INLINE_SECRET_VALUE/)

console.log('PASS leakcheck engine, provider/private-key/auth/URI/JWT/inline checks, placeholder skips, redaction, truncation and CLI checks')
