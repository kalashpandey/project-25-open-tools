/* SPDX-License-Identifier: MIT */
'use strict'
const el = id => document.getElementById(id)
let flow = {name:'Welcome tour',steps:[
  {target:'create',title:'Create your first project',body:'Start with a blank project or pick a template to get your team moving.'},
  {target:'activity',title:'See who’s active',body:'Check how many people used your workspace this week.'},
  {target:'team',title:'Meet your team',body:'Find everyone in this workspace and invite your collaborators.'}
]}
let index = 0
const metrics = {opened:0,saved:0,exported:0,completed:0}
function notice(text) {
  el('notice').textContent = text
  el('notice').hidden = !text
}
function select(n) {
  index = n
  el('name').value = flow.name
  el('wait').value = String(flow.steps[index].waitSeconds ?? 0)
  for (const key of ['target','title','body']) el(key).value = flow.steps[index][key]
  notice('')
  draw()
}
function draw() {
  const item = flow.steps[index], total = flow.steps.length
  el('count').textContent = total
  el('step').textContent = 'Edit step '+(index+1)
  el('length').textContent = [...item.body.trim()].length+' / 240'
  el('steps').replaceChildren()
  el('dots').replaceChildren()
  flow.steps.forEach((step,i)=>{
    const btn = document.createElement('button'), num = document.createElement('b'), txt = document.createElement('span')
    num.textContent = i+1
    txt.textContent = step.title || 'Untitled step'
    btn.append(num,txt)
    if (step.waitSeconds) {
      const badge = document.createElement('small')
      badge.textContent = step.waitSeconds+'s'
      badge.title = 'Maximum wait for target'
      btn.append(badge)
    }
    btn.setAttribute('aria-pressed',String(index===i))
    btn.onclick = ()=>{select(i);el('steps').children[i].focus()}
    el('steps').append(btn)
    const dot = document.createElement('b')
    if (index===i) dot.className = 'active'
    el('dots').append(dot)
  })
  el('up').disabled = el('back').disabled = !index
  el('remove').disabled = total===1
  el('down').disabled = index===total-1
  el('add').disabled = total===12
  el('position').textContent = 'STEP '+(index+1)+' OF '+total
  el('headline').textContent = item.title
  el('copy').textContent = item.body
  document.querySelector('article').classList.toggle('long',item.title.length>32 || item.body.length>110)
  el('next').textContent = index===total-1?'Finish ✓':'Next →'
  let match = false
  for (const btn of document.querySelectorAll('[data-id]')) {
    const picked = btn.dataset.id===item.target.trim()
    btn.classList.toggle('picked',picked)
    match ||= picked
  }
  el('check').textContent = match?'Sample target selected · Check your own page after export.':'Custom target · Only the message is shown here. Check your page after export.'
  try { PilotValidate(flow) } catch (e) {el('check').textContent = e.message}
}
for (const key of ['target','title','body','name']) el(key).oninput = e=>{
  if (key==='name') flow.name = e.target.value
  else flow.steps[index][key] = e.target.value
  notice('')
  draw()
}
for (const btn of document.querySelectorAll('[data-id]')) btn.onclick = ()=>{
  el('target').value = btn.dataset.id
  el('target').oninput({target:el('target')})
}
el('wait').onchange = ()=>{
  const seconds = Number(el('wait').value)
  if (seconds) flow.steps[index].waitSeconds = seconds
  else delete flow.steps[index].waitSeconds
  notice('')
  draw()
}
el('add').onclick = ()=>{
  flow.steps.push({target:'create',title:'New step',body:'Describe the next action.'})
  select(flow.steps.length-1)
  el('title').select()
}
el('remove').onclick = ()=>{
  flow.steps.splice(index,1)
  select(Math.min(index,flow.steps.length-1))
}
function move(by) {
  const dest = index+by
  ;[flow.steps[dest],flow.steps[index]] = [flow.steps[index],flow.steps[dest]]
  select(dest)
}
el('up').onclick = ()=>move(-1)
el('down').onclick = ()=>move(1)
el('back').onclick = ()=>select(index-1)
el('next').onclick = ()=>{
  if(index<flow.steps.length-1) return select(index+1)
  metrics.completed++
  select(0)
  notice('Preview complete. Use the install guide to check your page.')
}
function checked(fn) {
  try { fn(PilotValidate(flow)) }
  catch(e) {notice(e.message);el('notice').scrollIntoView({block:'nearest'})}
}
function download(name,content,type) {
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([content],{type}))
  a.download = name
  a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),10000)
}
el('save').onclick = ()=>checked(data=>{
  download('tour.json',JSON.stringify(data,null,2),'application/json')
  metrics.saved++
  notice('JSON download started. Open this file to edit later.')
})
el('export').onclick = ()=>checked(data=>{
  download('tour.js',PilotExport(data),'text/javascript')
  metrics.exported++
  notice('Script download started. See the install guide for target checks.')
})
el('open').onclick = ()=>el('file').click()
el('file').onchange = async e=>{
  const file = e.target.files[0]
  if (!file) return
  e.target.value = ''
  try {
    if(file.size>65536) throw Error('Choose a JSON file up to 64 KiB.')
    const data = PilotValidate(JSON.parse(await file.text()))
    if (!confirm('Replace this tour with the opened file? Unsaved edits will be lost.')) return
    flow = data
    metrics.opened++
    select(0)
    notice('Tour opened. Review each step before exporting.')
  } catch(err) {notice(err instanceof SyntaxError?'Invalid JSON. Check your file.':err.message)}
}
el('guide').onclick = ()=>checked(data=>{
  el('anchors').textContent = [...new Set(data.steps.map(s=>'data-pilot-id="'+s.target+'"'))].join('\n')
  document.querySelector('dialog').showModal()
})
el('close').onclick = ()=>document.querySelector('dialog').close()
select(0)
