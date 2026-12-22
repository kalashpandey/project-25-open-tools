import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import {checkWebhooks} from './engines/webhookcheck.mjs'

const sample = [
  {event_id: 'SECRET_EVT_1', status: 200, latency_ms: 120, url: 'https://secret.example/hook'},
  {event_id: 'SECRET_EVT_2', status: 500, latency_ms: 300},
  {event_id: 'SECRET_EVT_2', status: 200, latency_ms: 250},
  {event_id: 'SECRET_EVT_3', status: 503, latency_ms: 7000},
  {event_id: 'SECRET_EVT_4', status: 200, latency_ms: 80},
  {event_id: 'SECRET_EVT_4', status: 200, latency_ms: 90},
  {event_id: '', status: 200}
]

const res = checkWebhooks({logs: JSON.stringify(sample)})
assert.deepEqual(res.counts, {
  total: 7,
  succeeded: 4,
  failed: 2,
  missingField: 1,
  duplicateDelivery: 1,
  unresolvedFailure: 1,
  slow: 1
})
assert.equal(res.truncated, false)
assert.equal(res.maxLatencyMs, 5000)
assert.doesNotMatch(JSON.stringify(res), /SECRET_EVT|secret\.example/)

// NDJSON + custom latency threshold
const ndjson = [
  JSON.stringify({event_id: 'a', status: 200, latency_ms: 250}),
  JSON.stringify({event_id: 'b', status: 201, latency_ms: 50})
].join('\n')
const resNd = checkWebhooks({logs: ndjson, maxLatencyMs: 200})
assert.equal(resNd.counts.slow, 1)
assert.equal(resNd.counts.succeeded, 2)
assert.equal(resNd.counts.unresolvedFailure, 0)

// Truncation at 50 events
const many = Array.from({length: 60}, (_, i) => ({event_id: 'f' + i, status: 500}))
const resMany = checkWebhooks({logs: JSON.stringify(many)})
assert.equal(resMany.events.length, 50)
assert.equal(resMany.truncated, true)
assert.equal(resMany.counts.unresolvedFailure, 60)

// Validation errors
assert.throws(() => checkWebhooks({logs: '[]'}))
assert.throws(() => checkWebhooks({logs: 'not json'}))
assert.throws(() => checkWebhooks({logs: ndjson, maxLatencyMs: 0}))

// CLI smoke test
const cli = spawnSync(process.execPath, ['cli.mjs', 'webhookcheck'], {
  cwd: new URL('.', import.meta.url),
  input: JSON.stringify({logs: JSON.stringify(sample)}),
  encoding: 'utf8'
})
assert.equal(cli.status, 0, cli.stderr)
assert.deepEqual(JSON.parse(cli.stdout).counts, res.counts)
assert.doesNotMatch(cli.stdout + cli.stderr, /SECRET_EVT|secret\.example/)

console.log('PASS webhookcheck engine, NDJSON, latency threshold, redaction, truncation and CLI checks')
