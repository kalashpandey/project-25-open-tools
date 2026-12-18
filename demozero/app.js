// SPDX-License-Identifier: MIT
'use strict'
const $ = id => document.getElementById(id)
let model=DemoSample(), idx=0, mode='point', start=null, end=null, drag=false, cursor={x:50,y:50}, action, view=0
const current=()=>model.steps[idx]
const budget=24*1024*1024
const metrics={preview:0,exported:0,masked:0,completed:0}
function message(s=''){
  $('notice').textContent=s
  $('notice').hidden=!s
  if(s) $('notice').scrollIntoView({block:'nearest'})
}
function manifest(p){
  if(!p || !Array.isArray(p.steps) || p.steps.length>12) throw Error('Choose a DemoZero JSON project.')
  return DemoValidate({name:p.name,steps:p.steps.map(({image,...step})=>step)})
}
function project(){
  const p=manifest(model)
  p.steps.forEach((step,i)=>step.image=model.steps[i].image)
  return p
}
function fits(p){
  if(p.steps.reduce((n,s)=>n+s.image.length,0)>budget-65536)throw Error('Project too large. Use smaller screenshots or fewer screens.')
}
// Read raster dimensions before decoding. No HTML, SVG, URLs or external resources.
function dimensions(bytes){
  const v=new DataView(bytes.buffer,bytes.byteOffset,bytes.length)
  if(bytes.length>=24 && v.getUint32(0)===0x89504e47 && v.getUint32(4)===0x0d0a1a0a && v.getUint32(12)===0x49484452)
    return [v.getUint32(16),v.getUint32(20),'image/png']
  if(bytes[0]===255 && bytes[1]===216){
    let pos=2
    while(pos+9<bytes.length && bytes[pos]===255){
      while(bytes[pos]===255)pos++
      const tag=bytes[pos++]
      if(pos+7>=bytes.length || tag===218)break
      const len=v.getUint16(pos)
      if(len<2)break
      if([192,193,194].includes(tag))return [v.getUint16(pos+5),v.getUint16(pos+3),'image/jpeg']
      pos+=len
    }
  }
  throw Error('Choose a valid PNG or JPEG screenshot.')
}
function canvas(w,h){
  if(!w||!h||w*h>6000000||Math.max(w,h)>8192)throw Error('Use images up to 6 megapixels and 8192 px per side.')
  const c=document.createElement('canvas')
  c.width=w;c.height=h
  return c
}
async function repaint(bytes){
  const [w,h,mime]=dimensions(bytes)
  const c=canvas(w,h)
  const bitmap=await createImageBitmap(new Blob([bytes],{type:mime}))
  try {
    if(bitmap.width*bitmap.height!==w*h)throw Error('Unexpected dimensions.')
    c.width=bitmap.width;c.height=bitmap.height
    const ctx=c.getContext('2d',{alpha:false})
    ctx.fillStyle='#fff';ctx.fillRect(0,0,c.width,c.height)
    ctx.drawImage(bitmap,0,0)
    return c.toDataURL('image/png')
  } finally {bitmap.close()}
}
async function restore(file){
  if(!file||file.size>budget)throw Error('Choose a project up to 24 MiB.')
  const raw=JSON.parse(await file.text())
  const p=manifest(raw)
  for(const [i,step] of raw.steps.entries()){
    if(typeof step.image!=='string'||!step.image.startsWith('data:image/png;base64,iVBORw0KGgo'))throw Error('Invalid project image.')
    const bytes=Uint8Array.from(atob(step.image.slice(22)),c=>c.charCodeAt(0))
    p.steps[i].image=await repaint(bytes)
    fits({steps:p.steps.slice(0,i+1)})
  }
  return p
}
function place(el,pt){
  el.style.left=pt.x+'%';el.style.top=pt.y+'%'
}
function position(){
  const s=current()
  place($('pin'),s)
  $('coords').textContent=Math.round(s.x)+'%, '+Math.round(s.y)+'%'
}
function reset(){
  start=end=null;drag=false
  $('box').hidden=$('applyBar').hidden=true
  $('cursor').hidden=mode!=='mask'
  $('pin').hidden=mode==='mask'
  cursor={x:50,y:50}
  place($('cursor'),cursor)
  for(const k of ['point','mask'])$(''+k).setAttribute('aria-pressed',String(k===mode))
  $('hint').textContent=mode==='mask'?'Drag a rectangle or set two corners with arrows and Enter.':'Click the screen to place a hotspot. Arrow keys move it.'
}
function pending(){
  if(!start)return false
  message('Apply or cancel the pending mask first.')
  return true
}
function list(){
  $('list').replaceChildren()
  model.steps.forEach((s,i)=>{
    const button=document.createElement('button'),image=document.createElement('img'),label=document.createElement('span')
    image.src=s.image;image.alt=''
    const n=document.createElement('small'),title=document.createElement('b')
    n.textContent='STEP '+String(i+1).padStart(2,'0')
    title.textContent=s.title || 'Untitled'
    label.append(n,title);button.append(image,label)
    button.setAttribute('aria-pressed',String(i===idx))
    button.onclick=()=>{if(pending())return;select(i);$('list').children[i].focus({preventScroll:true})}
    $('list').append(button)
  })
  const active=$('list').children[idx],box=$('list')
  if(box.scrollHeight>box.clientHeight)box.scrollTop+=active.getBoundingClientRect().top-box.getBoundingClientRect().top-5
  if(box.scrollWidth>box.clientWidth)box.scrollLeft+=active.getBoundingClientRect().left-box.getBoundingClientRect().left-5
}
function select(i){
  idx=i;mode='point';reset();message()
  const s=current()
  $('name').value=model.name
  for(const key of ['title','body'])$(key).value=s[key]
  $('number').textContent='Step '+(i+1)
  $('count').textContent=model.steps.length+' / 12'
  $('length').textContent=[...s.body].length+' / 240'
  $('masks').textContent=s.masks
  $('up').disabled=!i;$('down').disabled=i===model.steps.length-1
  $('delete').disabled=model.steps.length===1
  $('add').disabled=model.steps.length>=12
  $('mask').disabled=s.masks>=50
  $('shot').src=s.image
  position();list()
}
$('shot').onload=()=>{
  const s=$('shot')
  $('dims').textContent=s.naturalWidth+' × '+s.naturalHeight
  $('stage').style.maxWidth=Math.max(100,540*s.naturalWidth/s.naturalHeight)+'px'
}
for(const k of ['title','body','name'])$(k).oninput=()=>{
  message()
  if(k==='name')model.name=$(k).value
  else current()[k]=$(k).value
  if(k==='title')$('list').children[idx].querySelector('b').textContent=current().title||'Untitled'
  $('length').textContent=[...current().body].length+' / 240'
}
function move(n){
  if(pending())return
  const s=model.steps.splice(idx,1)[0]
  model.steps.splice(idx+n,0,s);select(idx+n)
}
$('up').onclick=()=>move(-1)
$('down').onclick=()=>move(1)
$('delete').onclick=()=>{
  if(pending())return
  if(!confirm('Remove this screen and its caption?'))return
  model.steps.splice(idx,1);select(Math.min(idx,model.steps.length-1))
}
for(const k of ['point','mask'])$(k).onclick=()=>{if(pending())return;mode=k;reset();$('stage').focus({preventScroll:true})}
const clamp=v=>Math.max(0,Math.min(100,v))
function locationOf(e){
  const r=$('shot').getBoundingClientRect()
  return {x:clamp(100*(e.clientX-r.left)/r.width),y:clamp(100*(e.clientY-r.top)/r.height)}
}
function rectangle(){
  const rect={x:Math.min(start.x,end.x),y:Math.min(start.y,end.y)}
  place($('box'),rect)
  $('box').style.width=Math.abs(start.x-end.x)+'%'
  $('box').style.height=Math.abs(start.y-end.y)+'%'
  $('box').hidden=false
}
function finishRect(){
  if(start.x===end.x||start.y===end.y){reset();return}
  $('applyBar').hidden=false
  $('cursor').hidden=true
}
const stage=$('stage')
stage.onpointerdown=e=>{
  if(!e.isPrimary || e.button!==0 || !$('shot').naturalWidth)return
  stage.focus({preventScroll:true})
  const pt=locationOf(e)
  if(mode==='point'){Object.assign(current(),pt);position();return}
  if(pending())return
  reset();drag=true;start=end=pt
  stage.setPointerCapture(e.pointerId)
  $('cursor').hidden=true
}
stage.onpointermove=e=>{if(e.isPrimary&&drag){end=locationOf(e);rectangle()}}
stage.onpointerup=e=>{if(e.isPrimary&&drag){drag=false;end=locationOf(e);rectangle();finishRect()}}
stage.onpointercancel=()=>{if(drag)reset()}
stage.onkeydown=e=>{
  if(e.key==='Escape'){reset();return}
  if(!$('applyBar').hidden)return
  if(mode==='mask'&&e.key==='Enter'){
    e.preventDefault()
    if(!start){start={...cursor};end={...cursor};$('hint').textContent='Move to the opposite corner and press Enter.'}
    else {finishRect();if(!$('applyBar').hidden)$('apply').focus()}
    return
  }
  const d={ArrowLeft:[-1,0],ArrowRight:[1,0],ArrowUp:[0,-1],ArrowDown:[0,1]}[e.key]
  if(!d)return
  e.preventDefault()
  const pt=mode==='point'?current():cursor
  pt.x=clamp(pt.x+d[0]);pt.y=clamp(pt.y+d[1])
  position();place($('cursor'),cursor)
  if(start){end={...cursor};rectangle()}
}
$('cancel').onclick=()=>{reset();message()}
$('apply').onclick=()=>{
  if(!start||!end||current().masks>=50)return
  const shot=$('shot'),w=shot.naturalWidth,h=shot.naturalHeight
  if(!shot.complete || shot.getAttribute('src')!==current().image || !w)return
  const c=canvas(w,h),ctx=c.getContext('2d',{alpha:false})
  ctx.drawImage(shot,0,0)
  // Round outwards, with a one pixel safety margin on each side.
  const x=Math.floor(Math.min(start.x,end.x)*w/100)-1,y=Math.floor(Math.min(start.y,end.y)*h/100)-1
  ctx.fillStyle='#111827'
  ctx.fillRect(x,y,Math.ceil(Math.max(start.x,end.x)*w/100)+1-x,Math.ceil(Math.max(start.y,end.y)*h/100)+1-y)
  current().image=c.toDataURL('image/png')
  current().masks++;metrics.masked++
  select(idx)
  message('Mask applied permanently to this screen. Check the other screens too.')
}
function checked(fn){
  try{
    if(start)throw Error('Apply or cancel the pending mask first.')
    fits(model)
    fn(project())
  }catch(e){message(e.message)}
}
async function load(files,op){
  if(!files.length)return
  document.body.inert=true
  try {
    let data
    let focus=0
    if(op==='open') data=await restore(files[0])
    else {
      const items=op==='add'?[...model.steps]:[]
      focus=items.length
      if(items.length+files.length>12)throw Error('Limit the demo to 12 screens.')
      for(const file of files){
        if(!file.size || file.size>4194304)throw Error('Use screenshots up to 4 MiB each.')
        const image=await repaint(new Uint8Array(await file.arrayBuffer()))
        if(op==='replace'){
          items.push(...model.steps)
          items[idx]={...current(),image,masks:0}
          focus=idx
        }else items.push({title:'Step '+(items.length+1),body:'Click the highlighted area to continue.',x:50,y:50,masks:0,image})
        fits({steps:items})
      }
      data={name:op==='new'?'Untitled demo':model.name,steps:items}
    }
    if(op!=='add'&&!confirm(op==='replace'?'Replace this screenshot? Its masks will be cleared.':'Replace the current demo? Save your work first.'))return
    model=data;select(focus)
  }catch(e){message(e.name==='Error'?e.message:'Could not read that file. Use a supported image or saved project.')}
  finally{document.body.inert=false}
}
for(const op of ['new','add','replace','open'])$(op).onclick=()=>{
  if(start)return message('Apply or cancel the pending mask first.')
  action=op
  const f=$(op==='open'?'projectFile':'imageFile')
  f.multiple=op==='add'||op==='new';f.value='';f.click()
}
for(const id of ['imageFile','projectFile'])$(id).onchange=e=>load([...e.target.files],action)
function save(name,data,type){
  if(!confirm('Have you checked every image and caption? Uncovered details will be readable by recipients.'))return
  const a=document.createElement('a')
  a.href=URL.createObjectURL(new Blob([data],{type}));a.download=name;a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),20000)
  message('Download started. Review the saved file before sharing.')
  return true
}
$('export').onclick=()=>checked(p=>{if(save('demo.html',DemoPlayer(p),'text/html'))metrics.exported++})
$('save').onclick=()=>checked(p=>save('demo.json',JSON.stringify(p),'application/json'))
$('manifest').onclick=()=>checked(p=>save('manifest.json',JSON.stringify(manifest(p)),'application/json'))
function play(i){
  view=i
  const step=model.steps[i]
  $('viewName').textContent=model.name
  $('viewTitle').textContent=step.title
  $('viewBody').textContent=step.body
  $('viewShot').src=step.image
  place($('viewPin'),step)
  $('progress').textContent=(i+1)+' / '+model.steps.length
  $('prev').disabled=!i
  $('next').textContent=i===model.steps.length-1?'Replay':'Next →'
}
$('viewShot').onload=()=>{
  const img=$('viewShot')
  img.parentElement.style.maxWidth=420*img.naturalWidth/img.naturalHeight+'px'
}
$('preview').onclick=()=>checked(()=>{metrics.preview++;play(0);$('viewer').showModal()})
$('viewer').onclose=()=>{$('viewShot').removeAttribute('src')}
$('exit').onclick=()=>$('viewer').close()
$('prev').onclick=()=>play(Math.max(0,view-1))
$('viewPin').onclick=$('next').onclick=()=>{
  const last=view===model.steps.length-1
  if(last)metrics.completed++
  play(last?0:view+1)
}
$('viewer').onkeydown=e=>{
  if(e.key==='ArrowLeft')$('prev').click()
  if(e.key==='ArrowRight')$('next').click()
}
$('help').onclick=()=>{
  $('usage').textContent='This tab only · '+metrics.masked+' masks applied · '+metrics.preview+' previews · '+metrics.completed+' preview replays · '+metrics.exported+' HTML downloads started'
  $('guide').showModal()
}
$('close').onclick=()=>$('guide').close()
select(0)
