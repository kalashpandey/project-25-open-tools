#!/usr/bin/env node
import {once} from 'node:events'
import {decode,invoke,limit,record,tools} from './tools.mjs'

const versions = ['2025-11-25','2025-06-18','2025-03-26','2024-11-05']
const failure = (id,code,message)=>({jsonrpc:'2.0',id,error:{code,message}})
let initialized = false
let protocol

async function handle(message) {
  if (!record(message) || message.jsonrpc!=='2.0' || typeof message.method!=='string' ||
      ('id' in message && !Number.isSafeInteger(message.id) &&
      !(typeof message.id==='string' && message.id.length<=256))) {
    return failure(null,-32600,'Invalid request')
  }
  const {id,method,params={}} = message
  if (id===undefined) {
    if (method==='notifications/initialized' && protocol) initialized=true
    return
  }
  const ok = result=>({jsonrpc:'2.0',id,result})
  const invalid = ()=>failure(id,-32602,'Invalid parameters')
  if (!record(params)) return invalid()
  if (method==='ping') return ok({})
  if (method==='initialize') {
    if (protocol) return failure(id,-32600,'Already initialized')
    if (typeof params.protocolVersion!=='string') return invalid()
    protocol = versions.includes(params.protocolVersion)?params.protocolVersion:versions[0]
    return ok({protocolVersion:protocol,serverInfo:{name:'project-25-open-tools',version:'1.10.0'},capabilities:{tools:{}}})
  }
  if (!initialized) return failure(id,-32002,'Initialize the client first')
  if (method==='tools/list') return ok({tools})
  if (method!=='tools/call') return failure(id,-32601,'Method not found')
  if (!tools.some(t=>t.name===params.name)) return invalid()
  try {
    const data = await invoke(params.name,params.arguments)
    const result = {content:[{type:'text',text:JSON.stringify(data)}]}
    if (protocol>='2025-06-18') result.structuredContent=data
    return ok(result)
  } catch (error) {
    return ok({isError:true,content:[{type:'text',text:error.message}]})
  }
}

async function respond(bytes) {
  let result
  if (!bytes) result=failure(null,-32600,'Line exceeds 2 MiB')
  else {
    try { result=await handle(decode(bytes)) }
    catch { result=failure(null,-32700,'Parse error') }
  }
  if (result && !process.stdout.write(JSON.stringify(result)+'\n')) await once(process.stdout,'drain')
}

// Process one line at a time. Discard oversized lines through the next newline.
const line = Buffer.alloc(limit)
let length=0
for await (const chunk of process.stdin) {
  let start=0
  while (start<chunk.length) {
    const newline=chunk.indexOf(10,start)
    const end=newline===-1?chunk.length:newline
    if (length+end-start<=limit) chunk.copy(line,length,start,end)
    length=Math.min(limit+1,length+end-start)
    if (newline===-1) break
    if (length) await respond(length>limit?null:line.subarray(0,length))
    length=0
    start=end+1
  }
}
if (length) await respond(length>limit?null:line.subarray(0,length))
