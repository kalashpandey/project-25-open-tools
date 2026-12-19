import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { compareEnv, extractEnvKeys, parseEnv } from './engines/envdiff.mjs'

// Browser copy must stay byte-for-byte identical to the engine source.
const engineSrc = readFileSync(new URL('./engines/envdiff.mjs', import.meta.url), 'utf8')
const browserSrc = readFileSync(new URL('./envdiff/engine.mjs', import.meta.url), 'utf8')
assert.equal(browserSrc, engineSrc, 'envdiff/engine.mjs must match engines/envdiff.mjs')

// Core parsing: BOM, CRLF/CR/LF, comments, export, quotes, multiline, inline comments.
const ref = [
  '\uFEFF# Reference env',
  'export APP_URL=https://app.example.com # production URL',
  'PORT=3000',
  'PAYMENT_KEY=sk_test_SUPER_SECRET_1',
  'MULTI="line1\\nline2\nline3"',
  "SINGLE='literal\\nvalue' # keep literal",
  'BACKTICK=`raw`',
  'MISSING_KEY=value_secret_missing',
  'DUP=secret_a',
  'DUP=secret_b',
  'AMBIG=secret_ambig',
  'MATCHED=same_secret_val',
  'FLAGGED_MATCH=your_secret_here',
  '__proto__=safe_in_map'
].join('\r\n')

const target = [
  '# Target env',
  'APP_URL=http://localhost:3000',
  'PORT=8080',
  'PAYMENT_KEY=sk_live_SUPER_SECRET_2',
  'MULTI="line1\nline2\nline3"',
  "SINGLE='literal\\nvalue'",
  'BACKTICK=`raw`',
  'AMBIG=secret_1',
  'AMBIG=secret_2',
  'MATCHED=same_secret_val',
  'FLAGGED_MATCH=your_secret_here',
  'EMPTY_KEY=',
  'SPACE_KEY="padded_secret "',
  'EXTRA_KEY=extra_secret_val',
  '__proto__=safe_in_map'
].join('\n')

const result = compareEnv({ before: ref, after: target, ignoreKeys: ['PORT'] })
assert.equal(result.ignoredKeyCount, 1)
assert.equal(result.truncated, false)
assert.deepEqual(result.counts, {
  before: 13,
  after: 14,
  missing: 1,
  extra: 3,
  changed: 2,
  unchanged: 6,
  duplicate: 4,
  ambiguous: 1,
  emptyAfter: 1,
  placeholderAfter: 1,
  modeMismatch: 2,
  quotedWhitespace: 1,
  ignored: 1
})

// Secret values must never appear anywhere in results.
const serialized = JSON.stringify(result)
assert.doesNotMatch(serialized, /SUPER_SECRET|value_secret_missing|secret_a|secret_b|same_secret_val|padded_secret|extra_secret_val|localhost|sk_test|sk_live/)

// Priority ordering: missing, duplicate, ambiguous, modeMismatch, flagged before extra/ignored.
const missingEv = result.events.find(e => e.key === 'MISSING_KEY')
assert.deepEqual(missingEv, { kind: 'missing', beforeLine: 9, key: 'MISSING_KEY' })
const paymentEv = result.events.find(e => e.key === 'PAYMENT_KEY')
assert.deepEqual(paymentEv, { kind: 'changed', beforeLine: 4, afterLine: 4, key: 'PAYMENT_KEY', flags: ['mode_mismatch'] })
const flaggedMatchEv = result.events.find(e => e.key === 'FLAGGED_MATCH')
assert.deepEqual(flaggedMatchEv, { kind: 'unchanged', beforeLine: 14, afterLine: 13, key: 'FLAGGED_MATCH', flags: ['placeholder'] })
const spaceEv = result.events.find(e => e.key === 'SPACE_KEY')
assert.deepEqual(spaceEv, { kind: 'extra', afterLine: 15, key: 'SPACE_KEY', flags: ['quoted_whitespace'] })
const ignoredIdx = result.events.findIndex(e => e.kind === 'ignored')
assert.equal(ignoredIdx, result.events.length - 1, 'ignored events must appear last')

// Local -> remote URL transition should NOT trigger mode_mismatch.
const localToProd = compareEnv({
  before: 'APP_URL=http://localhost:3000\n',
  after: 'APP_URL=https://app.example.com\n'
})
assert.equal(localToProd.counts.modeMismatch, 0)
assert.equal(localToProd.counts.changed, 1)

// Single-quoted literal stays distinct from double-quoted newline escape.
const parsed = parseEnv("A='x\\ny'\nB=\"x\\ny\"")
assert.equal(parsed.items[0].value, 'x\\ny')
assert.equal(parsed.items[1].value, 'x\ny')

// Key extractor keeps unique keys in order.
assert.deepEqual(extractEnvKeys('A=1\nB=2\nA=3\n# C=4\nexport D=5'), ['A', 'B', 'D'])

// Malformed inputs & error redaction (never echo secrets or bad key text).
for (const bad of [
  'NO_EQUALS_SECRET',
  '1BAD_KEY=secret',
  'BAD KEY=secret',
  'KEY="unclosed_secret',
  "KEY='unclosed_secret",
  'KEY="ok" trailing_secret',
  'KEY=ok\0bad',
  'KEY=ok\uFFFDbad',
  'KEY=ok\uD800bad',
  'KEY=' + 'x'.repeat(16385),
  'a'.repeat(524289),
  Array.from({ length: 5001 }, (_, i) => `K${i}=v`).join('\n')
]) {
  assert.throws(() => compareEnv({ before: bad, after: 'OK=1' }), err => {
    assert.doesNotMatch(err.message, /secret|trailing|unclosed_secret|NO_EQUALS/)
    return true
  })
}

for (const badIgnore of [null, {}, 'PORT', ['PORT', 'PORT'], ['1BAD'], ['a'.repeat(129)], Array.from({ length: 129 }, (_, i) => `K${i}`)]) {
  assert.throws(() => compareEnv({ before: 'PORT=3000', after: 'PORT=3000', ignoreKeys: badIgnore }))
}
assert.throws(() => compareEnv(null))
assert.throws(() => compareEnv([]))

// Truncation & event prioritization when > 200 entries exist.
const manyRef = Array.from({ length: 260 }, (_, i) => `SKIP_${i}=a`).join('\n') + '\nCRITICAL_MISSING=secret'
const manyAfter = Array.from({ length: 260 }, (_, i) => `SKIP_${i}=b`).join('\n')
const manyResult = compareEnv({
  before: manyRef,
  after: manyAfter,
  ignoreKeys: Array.from({ length: 128 }, (_, i) => `SKIP_${i}`)
})
assert.equal(manyResult.truncated, true)
assert.equal(manyResult.events.length, 200)
assert.equal(manyResult.counts.missing, 1)
assert.equal(manyResult.counts.ignored, 128)
assert.equal(manyResult.events[0].kind, 'missing', 'missing key must stay at top when truncated')

console.log('PASS envdiff parsing, drift counts, hygiene flags, redaction, error safety, bounds and priority truncation')
