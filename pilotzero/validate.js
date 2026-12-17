// SPDX-License-Identifier: MIT
// Normalize plain JSON data only. Render copy with textContent, never as HTML.
globalThis.PilotValidate = function PilotValidate(flow) {
  'use strict'
  function shape(value, keys, label) {
    if (!value || typeof value !== 'object' || Array.isArray(value) ||
        Reflect.ownKeys(value).length !== keys.length ||
        !keys.every(key => Object.hasOwn(value,key))) {
      throw new Error(label + ' must contain exactly ' + keys.join(', ') + '.')
    }
  }
  function field(value, limit, label) {
    if (typeof value !== 'string' || /[\p{Cc}\p{Cs}\p{Bidi_Control}\u2028\u2029]/u.test(value)) {
      throw new Error(label + ' must be one line of plain text without control characters.')
    }
    const text = value.trim()
    if (!text || [...text].length > limit) {
      throw new Error(label + ' must contain 1–' + limit + ' characters.')
    }
    return text
  }

  shape(flow, ['name','steps'], 'Tour')
  const name = field(flow.name,60,'Tour name')
  const items = flow.steps
  if (!Array.isArray(items) || items.length < 1 || items.length > 12 ||
      Reflect.ownKeys(items).length !== items.length + 1) {
    throw new Error('Add 1–12 steps in an array.')
  }
  const steps = []
  for (let i = 0; i < items.length; i++) {
    const label = 'Step ' + (i + 1)
    const item = Object.hasOwn(items,i) ? items[i] : null
    const timed = item != null && Object.hasOwn(item, 'waitSeconds')
    const fields = ['target','title','body']
    if (timed) fields.push('waitSeconds')
    shape(item, fields, label)
    if (timed && (!Number.isInteger(item.waitSeconds) || item.waitSeconds < 0 || item.waitSeconds > 10)) {
      throw new Error(label + ' waitSeconds must be a whole number from 0 to 10.')
    }
    const target = field(item.target,48,label + ' target')
    if (!/^[a-zA-Z][a-zA-Z0-9_-]{0,47}$/.test(target)) {
      throw new Error(label + ' target must start with a letter. Use only A–Z, a–z, digits, underscores and hyphens.')
    }
    steps.push({...(timed ? {waitSeconds:item.waitSeconds} : {}), target, title:field(item.title,64,label + ' title'), body:field(item.body,240,label + ' body')})
  }
  return {name, steps}
}
