import {spawnSync} from 'node:child_process'
import assert from 'node:assert/strict'
import './engines/signofflink.js'

function run(script, args, input, status=0) {
  const r = spawnSync(process.execPath,[script,...args],{cwd:new URL('.',import.meta.url),input,timeout:15000,encoding:'utf8'})
  assert.ifError(r.error)
  assert.equal(r.status,status,r.stderr)
  if (status===0) assert.equal(r.stderr,'')
  else assert.equal(r.stdout,'')
  assert.doesNotMatch(r.stdout+r.stderr,/SENSITIVE|never-repeat|example-secret/)
  return status?r.stderr:r.stdout
}

const cli = (name,args,status)=>JSON.parse(run('cli.mjs',[name],JSON.stringify(args),status))
const plan = {billing:'customer_id,status\r\nSENSITIVE,canceled\na,active\nb,paused',access:'customer_id,access_status\nSENSITIVE,paid\na,paid\nb,free'}
const csv = {before:'sku,price\nSENSITIVE,4\nb,20',after:'sku,price\nSENSITIVE,3\nc,20',key:'sku'}
let review = await Sign.create('SENSITIVE','example-secret',['Editor'])
const pending = {snapshot:JSON.stringify(review)}
globalThis.location={origin:'https://example.invalid',pathname:'/'}
const fragment = new URL(await Sign.link(review)).hash
delete globalThis.location
const code = await Sign.reply(await Sign.request(fragment),'approve','never-repeat')
assert.equal((await Sign.preview(review,code)).decision,'approve')
review = await Sign.apply(review,code)
const approved = {snapshot:JSON.stringify(review)}
assert.deepEqual(cli('plandiff',plan).counts,{match:1,review:1,conflict:1})
assert.deepEqual(cli('signofflink',pending),{state:'waiting',stages:1,version:1,replies:0})
assert.equal(cli('signofflink',approved).state,'approved')
const changes = cli('csvdiff',csv)
for (const k of ['removed','added','changed']) assert.equal(changes.counts[k],1)
assert.equal(changes.events.length,3)
const paired = {
  before:'sku,zone,never-repeat\nSENSITIVE,A,4\nSENSITIVE,B,3',
  after:'zone,never-repeat,sku\nB,3,SENSITIVE\nA,6,SENSITIVE',
  key:'sku',secondKey:'zone'
}
const byPair = cli('csvdiff',paired)
assert.equal(byPair.counts.unchanged,1)
assert.deepEqual(byPair.events,[{kind:'changed',beforeRow:2,afterRow:3}])
const many = Array.from({length:56},(_,i)=>'k'+i+',20').join('\n')
const more = cli('csvdiff',{...csv,after:'sku,price\n'+many})
assert.equal(more.events.length,50)
assert.equal(more.truncated,true)
for (const [name,args] of [
  ['plandiff',{...plan,access:'never-repeat'}],
  ['signofflink',{snapshot:approved.snapshot.replace('example-secret','altered')}],
  ['csvdiff',{...csv,key:'never-repeat'}],
  ['csvdiff',{...csv,key:'x'.repeat(129)}],
  ['csvdiff',{...csv,before:'é'.repeat(262145)}],
  ['csvdiff',{...paired,secondKey:'  sku '}],
  ['csvdiff',{...paired,secondKey:''}],
  ['csvdiff',{...paired,secondKey:'x'.repeat(129)}],
  ['csvdiff',{...paired,secondKey:'missing'}],
  ['csvdiff',{...paired,secondKey:null}],
  ['plandiff',{...plan,secondKey:'zone'}],
  ['signofflink',{...pending,secondKey:'zone'}],
  ['csvdiff',{...csv,file:'never-repeat'}],
  ['toString',{}]
]) assert.ok(cli(name,args,1).error)
assert.match(run('cli.mjs',['plandiff'],Buffer.from([0xfe]),1),/JSON/)
assert.match(run('cli.mjs',['plandiff'],'x'.repeat(2097153),1),/2 MiB/)

const rpc=(method,id,params)=>JSON.stringify({jsonrpc:'2.0',method,id,params})
const session=[
  rpc('tools/list',0),
  rpc('initialize',1,{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'test',version:'1'}}),
  rpc('notifications/initialized'),
  rpc('tools/list',2),
  rpc('tools/call',3,{name:'plandiff',arguments:plan}),
  rpc('tools/call',4,{name:'csvdiff',arguments:csv}),
  rpc('tools/call',5,{name:'signofflink',arguments:approved}),
  rpc('tools/call',6,{name:'signofflink',arguments:{snapshot:'never-repeat'}}),
  rpc('tools/call',7,{name:'constructor',arguments:{}}),
  rpc('unknown',8),
  'never-repeat',
  'x'.repeat(2097153),
  rpc('tools/call',9,{name:'csvdiff',arguments:paired}),
  rpc('tools/call',10,{name:'csvdiff',arguments:{...paired,secondKey:' sku '}}),
  rpc('ping','still-alive')
]
const output = run('server.mjs',[],session.join('\r\n')+'\n').trim().split('\n').map(JSON.parse)
assert.equal(output.length,session.length-1)
const [early,init,list,billing,diff,sign,bad,missing,unknown,malformed,oversize,pairResult,pairError,ping] = output
assert.equal(early.error.code,-32002)
assert.equal(init.result.protocolVersion,'2025-11-25')
assert.deepEqual(list.result.tools.map(t=>t.name).sort(),['csvdiff','plandiff','signofflink'])
const schema = list.result.tools.find(t=>t.name==='csvdiff').inputSchema
assert.deepEqual(schema.required,['before','after','key'])
assert.equal(schema.properties.secondKey.type,'string')
assert.equal(schema.properties.secondKey.maxLength,128)
assert.deepEqual(pairResult.result.structuredContent,byPair)
assert.equal(pairError.result.isError,true)
assert.equal(billing.result.structuredContent.counts.conflict,1)
assert.deepEqual(diff.result.structuredContent,changes)
assert.equal(JSON.parse(sign.result.content[0].text).state,'approved')
assert.equal(bad.result.isError,true)
assert.equal(missing.error.code,-32602)
assert.equal(unknown.error.code,-32601)
assert.equal(malformed.error.code,-32700)
assert.equal(oversize.error.code,-32600)
assert.deepEqual(ping,{jsonrpc:'2.0',id:'still-alive',result:{}})
console.log('PASS three CLI and MCP tools, paired CSV keys, review receipts, redaction, size limits, malformed inputs and protocol recovery')
