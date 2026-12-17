const $ = id => document.getElementById(id)
const sample = {
  before:'sku,item,price,stock\nA10,Clay cup,12,30\nA11,Small bowl,16,20\nA12,Tea tray,24,8\nA13,Stone jug,28,4\nA14,Soap dish,8,12',
  after:'sku,item,price,stock\nA11,Small bowl,16,20\nA10,Clay cup,14,22\nA13,Stone jug,28,4\nA14,Soap dish,8,10\nA15,Oval plate,18,6',
  key:'sku',secondKey:''
}
const multiSample={
  before:'sku,location,stock\n001,North,12\n001,South,7\n002,North,6\n003,East,9',
  after:'sku,location,stock\n001,South,7\n001,North,10\n002,North,6\n003,West,9',
  key:'sku',secondKey:'location'
}
const fields=Object.keys(sample)
const skipped = new Set()
function changedScope(){
  $('skipCount').textContent=skipped.size ? skipped.size+' skipped' : 'All fields compared'
  $('restore').hidden=!skipped.size
  reset()
}
function refreshPicker(){
  skipped.clear()
  changedScope()
  const picker=$('ignoreList')
  picker.replaceChildren()
  if(pending.size || !$('before').value.trim()){
    picker.textContent='Open or paste the earlier CSV first.'
    return
  }
  try {
    const keys=[$('key').value.trim(),$('secondKey').value.trim()]
    const headers=compareHeaders($('before').value).filter(name=>!keys.includes(name))
    if(headers.length<2){
      picker.textContent='Keep at least one non-key column for comparison.'
      return
    }
    for(const name of headers){
      const label=element('label',''), box=element('input','')
      box.type='checkbox'
      box.onchange=()=>{
        if(box.checked) skipped.add(name)
        else skipped.delete(name)
        changedScope()
      }
      label.append(box,element('bdi',name))
      picker.append(label)
    }
  } catch(e) {picker.textContent=e.message}
}
$('restore').onclick=refreshPicker
const readValues=()=>{
  const values=Object.fromEntries(fields.map(k=>[k,$(k).value]))
  if(!values.secondKey.trim())delete values.secondKey
  if (skipped.size) values.ignoreColumns=[...skipped]
  return values
}
const matches=values=>fields.every(k=>$(k).value===values[k])
const pending=new Map()
function saveReport(counts,events,truncated){
  const report={counts,truncated,rows:events.map(({kind,beforeRow,afterRow})=>({kind,beforeRow,afterRow}))}
  if (skipped.size) report.ignoredColumnCount=skipped.size
  const link=document.createElement('a')
  link.href=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}))
  link.download='comparison-summary.json'
  link.click()
  setTimeout(()=>URL.revokeObjectURL(link.href),1500)
}
const names = {ignored:'Skipped only',changed:'Changed', added:'Added', removed:'Removed', duplicate:'Duplicate', blank:'Blank key', ambiguous:'Ambiguous'}
const reasons = {ignored:'Only skipped fields differ',added:'New key',removed:'Key missing',duplicate:'Repeated key',blank:'Missing key',ambiguous:'Multiple matches'}
function element(tag, text) {
  const e = document.createElement(tag)
  e.textContent = text
  return e
}
function reset(){
  $('results').hidden = true
  $('findings').replaceChildren()
  $('stats').replaceChildren()
  $('scope').replaceChildren()
  $('scope').hidden=true
  $('status').textContent = $('error').textContent = ''
  $('download').onclick=null
  const example=matches(sample), multi=matches(multiSample)
  $('multi').disabled=multi
  $('sample').textContent = example ? 'Fictional inventory' : multi ? 'Fictional warehouses' : 'Your data'
  $('example').disabled = example
}
function show({counts:c,events,truncated}){
  $('totals').textContent = c.before+' before · '+c.after+' after · '+c.unchanged+' unchanged'
  $('limit').hidden = !truncated
  const review = c.duplicate + c.blank + c.ambiguous
  $('note').textContent = 'Row numbers count the header as a record.' + (review ? ' Duplicate and blank keys and their ambiguous matches were excluded from change counts.' : '')
  const filters = {All:['all',c.changed+c.added+c.removed+review],Changed:['changed',c.changed],Added:['added',c.added],Removed:['removed',c.removed],'Needs review':['review',review]}
  if (skipped.size){
    filters.All[1]+=c.ignored
    filters['Skipped only']=['ignored',c.ignored]
    $('scope').hidden=false
    $('scope').append('Skipped columns · ')
    for(const [i,name] of [...skipped].entries()){
      if(i) $('scope').append(', ')
      $('scope').append(element('bdi',name))
    }
  }
  function filter(type){
    for(const button of $('stats').children) button.setAttribute('aria-pressed', String(button.value === type))
    const rows = events.filter(e => type === 'all' || type === e.kind || (type === 'review' && ['duplicate','blank','ambiguous'].includes(e.kind)))
    $('findings').replaceChildren()
    for(const e of rows){
      const row = document.createElement('tr')
      const kind = element('td',names[e.kind])
      kind.className = e.kind
      const details = document.createElement('td')
      if(e.columns) {
        for(const name of e.columns){
          if(details.childNodes.length) details.append(', ')
          details.append(element('bdi',name))
        }
      } else details.textContent = reasons[e.kind]
      row.append(kind,element('td',e.beforeRow ?? '—'),element('td',e.afterRow ?? '—'),details)
      $('findings').append(row)
    }
    $('empty').hidden = rows.length !== 0
    $('empty').textContent = truncated ? 'No matching rows in the displayed portion.' : type === 'all' ? 'No differences or key issues found.' : 'No findings in this view.'
    $('status').textContent = 'Findings shown: '+rows.length
  }
  for(const [label,[kind,n]] of Object.entries(filters)){
    const button = element('button',label+' '+n)
    button.value = kind
    button.onclick = ()=>filter(kind)
    $('stats').append(button)
  }
  filter('all')
  $('download').onclick=()=>saveReport(c,events,truncated)
  $('results').hidden = false
}
function run(scroll=true){
  if(pending.size)return
  reset()
  try{
    show(compare(readValues()))
    if(scroll){
      $('results').focus({preventScroll:true})
      $('results').scrollIntoView({block:'start'})
    }
  } catch(e) {
    $('error').textContent = e.message
  }
}
function setInputs(values){
  pending.clear()
  $('go').disabled=false
  for(const k of fields) $(k).value=values[k] ?? ''
  refreshPicker()
}
for(const k of fields) $(k).oninput=()=>{
  pending.delete(k)
  $('go').disabled=!!pending.size
  refreshPicker()
}
for(const k of ['before','after']){
  const picker=$(k+'File')
  $(k+'Open').onclick=()=>picker.click()
  picker.onchange=async()=>{
    const file=picker.files[0]
    if(!file)return
    picker.value=''
    const token=Symbol()
    pending.set(k,token)
    $('go').disabled=true
    refreshPicker()
    try{
      if(file.size>524288)throw Error('Choose a CSV up to 512 KiB.')
      if(!file.size)throw Error('The file is empty.')
      const bytes=await file.arrayBuffer()
      if(pending.get(k)!==token)return
      const text=new TextDecoder('utf-8',{fatal:true}).decode(bytes)
      if(!text.trim()||text.includes('\0'))throw Error('Choose a UTF-8 CSV.')
      $(k).value=text
      reset()
    }catch(e){
      if(pending.get(k)!==token)return
      $(k).value=''
      reset()
      $('error').textContent=(k==='before'?'Before':'After')+' cleared. '+(e instanceof TypeError?'Choose a UTF-8 CSV.':e.message)
    } finally {
      if(pending.get(k)===token){
        pending.delete(k)
        const message=$('error').textContent
        refreshPicker()
        $('error').textContent=message
      }
      $('go').disabled=!!pending.size
    }
  }
}
$('clear').onclick=()=>{setInputs({});$('before').focus()}
function loadSample(values){
  if(!matches(sample)&&!matches(multiSample)&&($('before').value||$('after').value)&&!confirm('Replace your CSVs with a fictional example?')) return
  setInputs(values)
  run(false)
}
$('example').onclick=()=>loadSample(sample)
$('multi').onclick=()=>loadSample(multiSample)
$('go').onclick=()=>run()
for(const key of ['key','secondKey'])$(key).onkeydown=e=>{if(e.key==='Enter')run()}
setInputs(sample)
run(false)
