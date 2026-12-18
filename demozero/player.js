// SPDX-License-Identifier: MIT
// Supply only canvas-repainted PNGs. The builder is responsible for pixel redaction.
globalThis.DemoPlayer = function DemoPlayer(project) {
  'use strict'
  function copy(value, limit) {
    if (typeof value !== 'string' || !value.trim() || [...value].length > limit ||
        /[\p{Cc}\p{Cs}\p{Bidi_Control}\u2028\u2029]/u.test(value)) throw Error('Check the demo text.')
    return value
  }
  function png(value) {
    const prefix = 'data:image/png;base64,'
    if (typeof value === 'string' && value.startsWith(prefix+'iVBORw0KGgoAAAANSUhEU')) {
      const encoded = value.slice(prefix.length)
      if (encoded.length >= 60 && encoded.length % 4 === 0 &&
          /^[A-Za-z0-9+/]+={0,2}$/.test(encoded) &&
          atob(encoded.slice(-20)).endsWith('\0\0\0\0IEND\xaeB\x60\x82')) return value
    }
    throw Error('Use a repainted PNG screenshot for every step.')
  }
  const name = copy(project?.name,60)
  if (!Array.isArray(project.steps) || !project.steps.length || project.steps.length > 12) throw Error('Include 1–12 steps.')
  const steps = Array.from(project.steps, ({title,body,x,y,image}) => {
    if (![x,y].every(n=>Number.isFinite(n) && n>=0 && n<=100)) throw Error('Check the target position.')
    return {title:copy(title,64),body:copy(body,240),x,y,image:png(image)}
  })
  // The template is inert text. Do not interpolate any project fields into executable markup.
  const data = JSON.stringify({name,steps}).replaceAll('&','\\u0026').replaceAll('<','\\u003c').replaceAll('>','\\u003e')
  // CSP hashes cover just the two static blocks, including their surrounding line breaks.
  return `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-yTf+TqcxmHRWge+7ii/5N0B77jpUJVZSog42pE+prmU='; style-src 'sha256-AnjejrEFQiTbKlKo5ro9tyikgwlMLVZr4/gKAThySqo='; img-src data:; object-src 'none'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DemoZero · Walkthrough</title>
<!--
MIT License

Copyright (c) 2026 Kalash Pandey

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
-->
<style>
*{box-sizing:border-box}
:root{color-scheme:dark;font:16px/1.5 system-ui,sans-serif;color:#f7faff;background:#091323}
body,h1,p{margin:0}
body{background:radial-gradient(ellipse at top,#1c3159,transparent 68%);min-height:100vh}
main{width:min(1160px,94%);margin:auto;padding:clamp(14px,3vh,32px) 0 24px}
header,.brand,nav,.caption,button,.status{display:flex;align-items:center}
header{gap:16px;margin-bottom:18px}
.brand{gap:9px;font-weight:740;letter-spacing:-.55px;font-size:19px}
.mark{background:#2677ff;border-radius:10px;width:32px;height:32px;display:grid;place-items:center}
.mark:after{content:"";border:solid transparent;border-width:7px 0 7px 11px;border-left-color:white;margin-left:3px}
#name{font-weight:550;color:#cbd9f1;border-left:1px solid #466080;padding-left:16px;overflow-wrap:anywhere}
button{justify-content:center;gap:8px;cursor:pointer;font:inherit;font-size:15px;font-weight:640;min-height:44px;border:1px solid #3a5276;border-radius:12px;background:#1d3251;color:#f7faff;padding:10px 18px}
button:hover{background:#2b466d}
button:disabled{cursor:default;opacity:.48}
button:focus-visible{outline:3px solid #fddb86;outline-offset:3px}
#replay{background:transparent;border-color:transparent;margin-left:auto;color:#b9cff0;padding:6px 10px}
#replay:hover{color:white;background:#1d3251}
svg{width:19px;height:19px;stroke:currentColor;stroke-width:2;stroke-linejoin:round;stroke-linecap:round;fill:none}
.viewer{background:#111f36;border:1px solid #314663;border-radius:22px;overflow:hidden;box-shadow:0 20px 60px #0003}
.stage{display:flex;align-items:center;justify-content:center;padding:clamp(23px,4vw,42px);min-height:200px;background:radial-gradient(#364766 1px,transparent 1px) 0 0 / 18px 18px,#0a162b}
figure{position:relative;margin:0;min-width:0;max-width:100%}
#shot{display:block;max-width:100%;max-height:58vh;width:auto;height:auto;box-shadow:0 14px 36px #0006}
#hotspot{position:absolute;transform:translate(-50%,-50%);width:44px;height:44px;border:0;border-radius:50%;padding:0;background:#1673ff44;box-shadow:0 0 0 1px #eff7ffaa}
#hotspot:after{content:"";width:17px;height:17px;border:3px solid white;border-radius:100%;background:#076aff;box-shadow:0 0 0 3px #005dea99,0 2px 7px #09132388}
#hotspot:hover{background:#1673ff88}
[hidden]{display:none!important}
#problem{color:#ffe29e}
.caption{padding:clamp(17px,3vw,33px);gap:28px;justify-content:space-between}
.copy{min-width:0;flex:1;overflow-wrap:anywhere}
.status{gap:14px;color:#9fc7ff;font-size:13px;font-weight:650;letter-spacing:.7px}
progress{width:min(125px,40%);height:5px;accent-color:#4999ff;border:0;border-radius:9px;overflow:hidden}
progress::-webkit-progress-bar{background:#334869}
progress::-webkit-progress-value{background:#4999ff}
h1{font-size:clamp(21px,3vw,30px);line-height:1.22;margin:8px 0;letter-spacing:-.6px}
#body{color:#c3d1e7;max-width:68ch}
nav{gap:10px}
#next{background:#1462e6;border-color:#4185ff;min-width:118px}
#next:hover{background:#0f54c9}
footer{color:#9bafce;text-align:center;font-size:13px;margin-top:16px}
@media(max-width:730px){
.caption{flex-direction:column;gap:18px;align-items:stretch}
nav button{flex:1;padding:10px 5px;font-size:14px}
header{flex-wrap:wrap;gap:6px}
#name{order:3;flex-basis:100%;padding:0;border:0;font-size:15px}
footer{display:none}
#shot{max-height:46vh}
.viewer{border-radius:15px}
}
</style>
</head><body>
<main>
<header><span class="brand"><span class="mark" aria-hidden="true"></span>DemoZero</span><span id="name"></span>
<button type="button" id="replay" aria-label="Restart walkthrough"><svg aria-hidden="true" viewBox="0 0 24 24"><path d="M4 5v6h6M4 11a8 8 0 1 1 1 6"/></svg>Restart</button></header>
<div class="viewer">
<div class="stage">
<figure><img id="shot" alt=""><button id="hotspot" type="button" aria-label="Advance walkthrough"></button></figure>
<p id="problem" role="alert" hidden>This screenshot could not be displayed. Try another step.</p>
</div>
<div class="caption">
<div class="copy" aria-live="polite" aria-atomic="true">
<div class="status"><span id="counter"></span><progress id="progress" aria-label="Walkthrough progress"></progress></div>
<h1 id="title"></h1><p id="body"></p>
</div>
<nav aria-label="Walkthrough"><button type="button" id="prev">Previous</button><button type="button" id="next">Next</button></nav>
</div></div>
<footer>Use the ← and → keys to navigate, or select the blue target.</footer>
<noscript>This walkthrough needs JavaScript enabled.</noscript>
</main>
<template id="data">${data}</template>
<script>
'use strict'
const el = id => document.getElementById(id)
const {name:demoName,steps} = JSON.parse(el('data').content.textContent)
el('data').remove()
el('name').textContent = document.title = demoName
el('progress').max = steps.length
let index = 0
function imageState(ok) {
  el('shot').parentElement.hidden = !ok
  el('problem').hidden = ok
}
el('shot').onerror = () => imageState(false)
el('shot').onload = () => imageState(true)
function show(i) {
  if (i<0 || i>=steps.length) return
  index = i
  const current = steps[i]
  const last = i===steps.length-1
  el('title').textContent = current.title
  el('body').textContent = current.body
  el('counter').textContent = (i+1)+' / '+steps.length
  el('progress').value = i+1
  el('prev').disabled = !i
  el('next').textContent = last ? 'Replay' : 'Next'
  el('shot').alt = 'Step '+(i+1)+' screenshot · '+current.title
  el('shot').src = current.image
  el('hotspot').style.left = current.x+'%'
  el('hotspot').style.top = current.y+'%'
  el('hotspot').setAttribute('aria-label',last ? 'Replay walkthrough' : 'Advance to next step')
}
function next() { show((index+1)%steps.length) }
el('next').onclick = el('hotspot').onclick = next
el('prev').onclick = () => show(index-1)
el('replay').onclick = () => show(0)
document.addEventListener('keydown',event=>{
  if(event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return
  const keys = {ArrowLeft:index-1, ArrowRight:index+1, Home:0, End:steps.length-1}
  if (Object.hasOwn(keys,event.key)) {
    event.preventDefault()
    show(keys[event.key])
  }
})
show(0)
</script></body></html>`
}
