// SPDX-License-Identifier: MIT
// Validate data only. Render text with textContent. This cannot check image pixels.
globalThis.DemoValidate = function DemoValidate(manifest) {
  'use strict'
  function shape(value,keys,label) {
    if (value === null || typeof value !== 'object' || Array.isArray(value) ||
        Reflect.ownKeys(value).length !== keys.length || !keys.every(key=>Object.hasOwn(value,key))) {
      throw new Error(label+' must contain only '+keys.join(', ')+'.')
    }
  }
  function text(value,limit,label) {
    if (typeof value !== 'string' || /[\p{Cc}\p{Cs}\p{Bidi_Control}\u2028\u2029]/u.test(value)) {
      throw new Error(label+' must be one line of plain text without control characters.')
    }
    const clean = value.trim()
    if (!clean || [...clean].length > limit) throw new Error(label+' must contain 1–'+limit+' characters.')
    return clean
  }
  shape(manifest,['name','steps'],'Manifest')
  const name = text(manifest.name,60,'Demo name')
  const items = manifest.steps
  if (!Array.isArray(items) || items.length < 1 || items.length > 12 ||
      Reflect.ownKeys(items).length !== items.length+1) throw new Error('Supply 1–12 demo steps.')
  const steps = []
  for (let i=0; i<items.length; i++) {
    const label = 'Step '+(i+1)
    const item = Object.hasOwn(items,i) ? items[i] : null
    shape(item,['title','body','x','y','masks'],label)
    const title = text(item.title,64,label+' title')
    const body = text(item.body,240,label+' body')
    const {x,y,masks} = item
    if (![x,y].every(n=>Number.isFinite(n) && n>=0 && n<=100)) {
      throw new Error(label+' target percentages must be numbers from 0 to 100.')
    }
    if (!Number.isInteger(masks) || masks<0 || masks>50) {
      throw new Error(label+' masks must be an integer from 0 to 50.')
    }
    steps.push({title,body,x,y,masks})
  }
  return {name,steps}
}
