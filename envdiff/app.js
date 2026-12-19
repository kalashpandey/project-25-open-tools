import { compareEnv, extractEnvKeys } from './engine.mjs'

const $ = id => document.getElementById(id)

const SAMPLE = {
  before: [
    '# Fictional .env.example',
    'APP_URL=https://app.example.com',
    'PORT=3000',
    'PAYMENT_KEY=sk_test_example000',
    'WEBHOOK_SECRET=your_webhook_secret_here',
    'DB_HOST=db.example.internal',
    'FEATURE_FLAG=true'
  ].join('\n'),
  after: [
    '# Fictional .env.production',
    'APP_URL=http://localhost:3000',
    'PORT=8080',
    'PAYMENT_KEY=sk_live_example999',
    'WEBHOOK_SECRET=your_webhook_secret_here',
    'FEATURE_FLAG="true "',
    'EXTRA_CACHE_URL=redis://cache.example.internal'
  ].join('\n')
}

const LABELS = {
  missing: 'Missing',
  extra: 'Extra',
  duplicate: 'Duplicate',
  ambiguous: 'Ambiguous',
  changed: 'Changed',
  unchanged: 'Flagged match',
  ignored: 'Skipped'
}

const FLAG_LABELS = {
  empty: 'empty value',
  placeholder: 'placeholder',
  mode_mismatch: 'mode mismatch',
  quoted_whitespace: 'quoted whitespace'
}

const skipped = new Set()
const pending = new Map()

function el(tag, text, className) {
  const node = document.createElement(tag)
  if (text !== undefined) node.textContent = text
  if (className) node.className = className
  return node
}

function clearResults() {
  $('results').hidden = true
  $('findingsBody').replaceChildren()
  $('filterBar').replaceChildren()
  $('hygieneBar').replaceChildren()
  $('hygieneBar').hidden = true
  $('error').textContent = ''
  $('liveStatus').textContent = ''
  $('downloadBtn').onclick = null
}

function updateSampleLabel() {
  const isSample = $('beforeInput').value === SAMPLE.before && $('afterInput').value === SAMPLE.after
  $('sampleLabel').textContent = isSample ? 'Fictional example loaded' : 'Your data (local memory)'
  $('loadExample').disabled = isSample
}

function updateSkipSummary() {
  $('skipSummary').textContent = skipped.size ? `${skipped.size} skipped` : 'All keys checked'
  $('restoreBtn').hidden = skipped.size === 0
}

function refreshPicker() {
  skipped.clear()
  updateSkipSummary()
  clearResults()
  const list = $('ignoreList')
  list.replaceChildren()
  if (pending.size || !$('beforeInput').value.trim()) {
    list.textContent = 'Open or paste a reference .env first.'
    return
  }
  try {
    const keys = extractEnvKeys($('beforeInput').value, 'Reference')
    if (!keys.length) {
      list.textContent = 'No keys found in the reference input.'
      return
    }
    for (const key of keys) {
      const label = el('label')
      const box = el('input')
      box.type = 'checkbox'
      box.onchange = () => {
        if (box.checked) skipped.add(key)
        else skipped.delete(key)
        updateSkipSummary()
        clearResults()
      }
      label.append(box, el('bdi', key))
      list.append(label)
    }
  } catch (err) {
    list.textContent = err.message
  }
}

function downloadRedacted(result) {
  const payload = {
    counts: result.counts,
    ...(result.ignoredKeyCount ? { ignoredKeyCount: result.ignoredKeyCount } : {}),
    rows: result.events.map(({ kind, beforeLine, afterLine, flags }) => ({
      kind,
      ...(beforeLine !== undefined ? { beforeLine } : {}),
      ...(afterLine !== undefined ? { afterLine } : {}),
      ...(flags ? { flags } : {})
    })),
    truncated: result.truncated
  }
  const url = URL.createObjectURL(new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }))
  const link = el('a')
  link.href = url
  link.download = 'envdiff-redacted-summary.json'
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1500)
}

function render(result) {
  const c = result.counts
  $('totals').textContent = `${c.before} reference · ${c.after} target · ${c.unchanged} matching`
  $('limitNote').hidden = !result.truncated

  const hygiene = $('hygieneBar')
  hygiene.replaceChildren()
  const alerts = [
    [c.modeMismatch, 'mode mismatch', true],
    [c.placeholderAfter, 'placeholder', false],
    [c.emptyAfter, 'empty target value', false],
    [c.quotedWhitespace, 'quoted whitespace', false]
  ]
  for (const [count, text, danger] of alerts) {
    if (count > 0) hygiene.append(el('span', `${count} ${text}`, danger ? 'pill danger' : 'pill'))
  }
  hygiene.hidden = hygiene.children.length === 0

  const issues = c.missing + c.duplicate + c.ambiguous
  const filters = [
    ['all', 'All', result.events.length],
    ['missing', 'Missing', c.missing],
    ['extra', 'Extra', c.extra],
    ['changed', 'Changed', c.changed],
    ['review', 'Needs review', c.duplicate + c.ambiguous],
    ['flagged', 'Flagged', result.events.filter(e => e.flags && e.flags.length > 0).length]
  ]
  if (skipped.size) filters.push(['ignored', 'Skipped', c.ignored || 0])

  function applyFilter(active) {
    for (const btn of $('filterBar').children) {
      btn.setAttribute('aria-pressed', String(btn.value === active))
    }
    const rows = result.events.filter(e => {
      if (active === 'all') return true
      if (active === 'review') return e.kind === 'duplicate' || e.kind === 'ambiguous'
      if (active === 'flagged') return Boolean(e.flags && e.flags.length)
      return e.kind === active
    })
    const body = $('findingsBody')
    body.replaceChildren()
    for (const ev of rows) {
      const tr = el('tr')
      const kindTd = el('td')
      kindTd.append(el('span', LABELS[ev.kind] || ev.kind, `tag ${ev.kind}`))
      const keyTd = el('td', ev.key, 'keycell')
      const beforeTd = el('td', ev.beforeLine ?? '—')
      const afterTd = el('td', ev.afterLine ?? '—')
      const flagsTd = el('td', ev.flags ? ev.flags.map(f => FLAG_LABELS[f] || f).join(', ') : '—')
      tr.append(kindTd, keyTd, beforeTd, afterTd, flagsTd)
      body.append(tr)
    }
    $('emptyState').hidden = rows.length !== 0
    $('emptyState').textContent = result.truncated
      ? 'No matching rows in the displayed portion.'
      : issues === 0 && active === 'all'
        ? 'No drift or hygiene issues found.'
        : 'No findings in this filter.'
    $('liveStatus').textContent = `Findings shown: ${rows.length}`
  }

  const bar = $('filterBar')
  bar.replaceChildren()
  for (const [value, label, count] of filters) {
    const btn = el('button', `${label} ${count}`)
    btn.type = 'button'
    btn.value = value
    btn.onclick = () => applyFilter(value)
    bar.append(btn)
  }
  applyFilter('all')

  $('downloadBtn').onclick = () => downloadRedacted(result)
  $('results').hidden = false
}

function runCheck(focusResults = true) {
  if (pending.size) return
  clearResults()
  try {
    const result = compareEnv({
      before: $('beforeInput').value,
      after: $('afterInput').value,
      ...(skipped.size ? { ignoreKeys: [...skipped] } : {})
    })
    render(result)
    if (focusResults) {
      $('results').focus({ preventScroll: true })
      $('results').scrollIntoView({ block: 'start' })
    }
  } catch (err) {
    $('error').textContent = err.message
  }
}

for (const id of ['beforeInput', 'afterInput']) {
  $(id).oninput = () => {
    pending.delete(id)
    $('compareBtn').disabled = pending.size > 0
    updateSampleLabel()
    refreshPicker()
  }
}

for (const side of ['before', 'after']) {
  const input = $(side + 'Input')
  const picker = $(side + 'File')
  $(side + 'Open').onclick = () => picker.click()
  picker.onchange = async () => {
    const file = picker.files[0]
    if (!file) return
    picker.value = ''
    const token = Symbol()
    pending.set(input.id, token)
    $('compareBtn').disabled = true
    try {
      if (file.size > 524288) throw Error('Choose a file up to 512 KiB.')
      const bytes = await file.arrayBuffer()
      if (pending.get(input.id) !== token) return
      const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
      if (text.includes('\0')) throw Error('Choose a valid UTF-8 .env file.')
      input.value = text
      updateSampleLabel()
      refreshPicker()
    } catch (err) {
      if (pending.get(input.id) !== token) return
      input.value = ''
      refreshPicker()
      $('error').textContent = err instanceof TypeError ? 'Choose a valid UTF-8 .env file.' : err.message
    } finally {
      if (pending.get(input.id) === token) {
        pending.delete(input.id)
        const preserved = $('error').textContent
        refreshPicker()
        $('error').textContent = preserved
      }
      $('compareBtn').disabled = pending.size > 0
    }
  }
}

$('compareBtn').onclick = () => runCheck(true)
$('restoreBtn').onclick = refreshPicker
$('clearBtn').onclick = () => {
  $('beforeInput').value = ''
  $('afterInput').value = ''
  updateSampleLabel()
  refreshPicker()
  $('beforeInput').focus()
}
$('swapBtn').onclick = () => {
  const a = $('beforeInput').value
  $('beforeInput').value = $('afterInput').value
  $('afterInput').value = a
  updateSampleLabel()
  refreshPicker()
  if (a || $('beforeInput').value) runCheck(false)
}
$('loadExample').onclick = () => {
  const isCustom =
    ($('beforeInput').value || $('afterInput').value) &&
    !($('beforeInput').value === SAMPLE.before && $('afterInput').value === SAMPLE.after)
  if (isCustom && !confirm('Replace your inputs with the fictional example?')) return
  $('beforeInput').value = SAMPLE.before
  $('afterInput').value = SAMPLE.after
  updateSampleLabel()
  refreshPicker()
  runCheck(false)
}

$('beforeInput').value = SAMPLE.before
$('afterInput').value = SAMPLE.after
updateSampleLabel()
refreshPicker()
runCheck(false)
