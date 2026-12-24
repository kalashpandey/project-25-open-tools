import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import {checkDocker} from './engines/dockercheck.mjs'

const dirtyDockerfile = [
  '\uFEFF# Synthetic multi-stage Dockerfile',
  'ARG GLOBAL_TAG=v1',
  'FROM node:latest AS builder',
  'WORKDIR /app',
  'COPY . .',
  'RUN apt-get update && apt-get install -y \\',
  '  # inline comment inside continuation',
  '  curl',
  'ENV API_SECRET=REAL_SENSITIVE_SECRET_123',
  'ARG DB_PASSWORD=changeme',
  'ADD https://example.invalid/bundle.tar.gz /tmp/',
  'RUN curl -s https://example.invalid/setup.sh | bash && sudo chmod 777 /tmp/SENSITIVE_DIR',
  'EXPOSE 22 8080',
  'MAINTAINER legacy@example.invalid',
  '',
  'FROM builder',
  'COPY --from=builder /app/dist /app/dist',
  'USER root',
  'USER appuser',
  'USER 0',
  'HEALTHCHECK NONE'
].join('\r\n')

const res = checkDocker({dockerfile: dirtyDockerfile})
assert.deepEqual(res.counts, {
  linesChecked: 21,
  instructionsParsed: 17,
  stages: 2,
  valid: 17,
  invalid: 0,
  warnings: 10,
  unpinnedBase: 1,
  missingUser: 1,
  missingHealthcheck: 1,
  secretExposed: 1,
  riskyRun: 2,
  addUsage: 1,
  copyAllContext: 1,
  insecureExpose: 1
})
assert.equal(res.truncated, false)
assert.equal(res.events.length, 10)
assert.doesNotMatch(
  JSON.stringify(res),
  /REAL_SENSITIVE_SECRET_123|SENSITIVE_DIR|example\.invalid|node:latest|builder|appuser|legacy@example/
)

assert.deepEqual(res.events[0], {kind: 'stage_warning', line: 3, flags: ['unpinned_latest_tag']})
assert.deepEqual(res.events[1], {kind: 'instruction_warning', line: 5, flags: ['copy_all_context']})
assert.deepEqual(res.events[2], {kind: 'instruction_warning', line: 6, flags: ['apt_without_cleanup']})
assert.deepEqual(res.events[3], {kind: 'instruction_warning', line: 9, flags: ['secret_in_env_or_arg']})
assert.deepEqual(res.events[4], {kind: 'instruction_warning', line: 11, flags: ['add_instead_of_copy']})
assert.deepEqual(res.events[5], {kind: 'instruction_warning', line: 12, flags: ['pipe_to_shell', 'sudo_in_run', 'insecure_chmod']})
assert.deepEqual(res.events[6], {kind: 'instruction_warning', line: 13, flags: ['insecure_port_exposed']})
assert.deepEqual(res.events[7], {kind: 'instruction_warning', line: 14, flags: ['deprecated_maintainer']})
assert.deepEqual(res.events[8], {kind: 'stage_warning', line: 20, flags: ['missing_non_root_user']})
assert.deepEqual(res.events[9], {kind: 'stage_warning', line: 16, flags: ['missing_healthcheck']})

// Clean multi-stage Dockerfile with digest pinning, scratch/stage reuse, placeholder ARG, apt cleanup, non-root USER, HEALTHCHECK
const cleanDockerfile = [
  'FROM node:22-alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef AS build',
  'WORKDIR /app',
  'COPY package.json ./',
  'RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*',
  'ARG NPM_TOKEN',
  'ENV API_KEY=<REDACTED>',
  'FROM localhost:5000/runtime:1.2.3',
  'COPY --from=build /app/dist /app/dist',
  'EXPOSE 8080/tcp',
  'USER 10001:10001',
  'HEALTHCHECK --interval=30s CMD node -e "process.exit(0)"'
].join('\n')

const clean = checkDocker({dockerfile: cleanDockerfile})
assert.deepEqual(clean.counts, {
  linesChecked: 11,
  instructionsParsed: 11,
  stages: 2,
  valid: 11,
  invalid: 0,
  warnings: 0,
  unpinnedBase: 0,
  missingUser: 0,
  missingHealthcheck: 0,
  secretExposed: 0,
  riskyRun: 0,
  addUsage: 0,
  copyAllContext: 0,
  insecureExpose: 0
})
assert.equal(clean.events.length, 0)

// Invalid instructions & syntax checks
const invalidDockerfile = [
  'RUN echo before-from',
  'FROM node:22-alpine',
  'BOGUSCMD arg1',
  'EXPOSE 99999',
  'WORKDIR'
].join('\n')
const inv = checkDocker({dockerfile: invalidDockerfile})
assert.equal(inv.counts.valid, 1)
assert.equal(inv.counts.invalid, 4)
assert.equal(inv.counts.warnings, 2)
assert.deepEqual(inv.events.slice(0, 4), [
  {kind: 'invalid_instruction', line: 1, flags: ['instruction_before_from']},
  {kind: 'invalid_instruction', line: 3, flags: ['invalid_instruction']},
  {kind: 'invalid_instruction', line: 4, flags: ['invalid_expose_port']},
  {kind: 'invalid_instruction', line: 5, flags: ['missing_argument']}
])

// Truncation at 50 events while preserving exact counts
const many = ['FROM node:22-alpine', ...Array.from({length: 55}, () => 'ADD file.txt /app/'), 'USER app', 'HEALTHCHECK CMD true'].join('\n')
const trunc = checkDocker({dockerfile: many})
assert.equal(trunc.events.length, 50)
assert.equal(trunc.truncated, true)
assert.equal(trunc.counts.addUsage, 55)
assert.equal(trunc.counts.warnings, 55)

// Validation errors never echo input
for (const bad of ['', '   \n', '# comment only\n# second line', 'x\0y', 'x\uFFFDy', 'x\uD800y', 'a'.repeat(524289), Array(20001).fill('# c').join('\n')]) {
  assert.throws(() => checkDocker({dockerfile: bad}), err => {
    assert.doesNotMatch(err.message, /comment only|x\0|a{10}/)
    return true
  })
}
assert.throws(() => checkDocker(null))
assert.throws(() => checkDocker([]))

// CLI smoke test
const cli = spawnSync(process.execPath, ['cli.mjs', 'dockercheck'], {
  cwd: new URL('.', import.meta.url),
  input: JSON.stringify({dockerfile: dirtyDockerfile}),
  encoding: 'utf8'
})
assert.equal(cli.status, 0, cli.stderr)
assert.deepEqual(JSON.parse(cli.stdout), res)
assert.doesNotMatch(cli.stdout + cli.stderr, /REAL_SENSITIVE_SECRET_123|SENSITIVE_DIR|example\.invalid|node:latest/)

console.log('PASS dockercheck engine, multi-stage & pinning checks, secret/RUN/ADD/COPY/EXPOSE hygiene, redaction, truncation and CLI checks')
