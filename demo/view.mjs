const $ = id => document.getElementById(id)
const sample = {
  before:'sku,item,price,stock\nA10,Clay cup,12,30\nA11,Small bowl,16,20\nA12,Tea tray,24,8\nA13,Stone jug,28,4\nA14,Soap dish,8,12',
  after:'sku,item,price,stock\nA11,Small bowl,16,20\nA10,Clay cup,14,22\nA13,Stone jug,28,4\nA14,Soap dish,8,10\nA15,Oval plate,18,6',
  key:'sku'
}
const fields = Object.keys(sample)
const readValues = () => Object.fromEntries(fields.map(k=>[k,$(k).value]))
const names = {changed:'Changed', added:'Added', removed:'Removed', duplicate:'Duplicate', blank:'Blank key', ambiguous:'Ambiguous'}
const reasons = {added:'New key',removed:'Key missing',duplicate:'Repeated key',blank:'Missing key',ambiguous:'Multiple matches'}
function element(tag, text) {
  const e = document.createElement(tag)
  e.textContent = text
  return e
}
function reset(){
  $('results').hidden = true
  $('findings').replaceChildren()
  $('stats').replaceChildren()
  $('status').textContent = $('error').textContent = ''
  const example = fields.every(k=>$(k).value === sample[k])
  $('sample').textContent = example ? 'Fictional inventory' : 'CSV text'
  $('example').disabled = example
}
function show({counts:c,events,truncated}){
  $('totals').textContent = c.before+' before · '+c.after+' after · '+c.unchanged+' unchanged'
  $('limit').hidden = !truncated
  const review = c.duplicate + c.blank + c.ambiguous
  $('note').textContent = 'Row numbers count the header as a record.' + (review ? ' Duplicate and blank keys and their ambiguous matches were excluded from change counts.' : '')
  const filters = {All:['all',c.changed+c.added+c.removed+review],Changed:['changed',c.changed],Added:['added',c.added],Removed:['removed',c.removed],'Needs review':['review',review]}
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
    $('empty').textContent = type === 'all' ? 'No differences or key issues found.' : 'No findings in this view.'
    $('status').textContent = 'Findings shown: '+rows.length
  }
  for(const [label,[kind,n]] of Object.entries(filters)){
    const button = element('button',label+' '+n)
    button.value = kind
    button.onclick = ()=>filter(kind)
    $('stats').append(button)
  }
  filter('all')
  $('results').hidden = false
}
function run(scroll=true){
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
  for(const k of fields) $(k).value = values[k] ?? ''
  reset()
}
for(const k of fields) $(k).oninput = reset
$('clear').onclick = ()=>{setInputs({});$('before').focus()}
$('example').onclick = ()=>{
  if(($('before').value || $('after').value) && !confirm('Replace the current CSVs with the fictional example?')) return
  setInputs(sample)
  run(false)
}
$('go').onclick = ()=>run()
$('key').onkeydown = e=>{if(e.key==='Enter')run()}
setInputs(sample)
run(false)
