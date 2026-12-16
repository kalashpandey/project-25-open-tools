import {reconcile} from './engines/plandiff.mjs'
import './engines/signofflink.js'
import {compare} from './engines/csvdiff.mjs'

export const limit = 2 * 1024 * 1024
const fieldLimit = 512 * 1024

export function decode(bytes) {
  return JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(bytes))
}

const definitions = {
  plandiff: {
    description: 'Count conflicts between billing and app access CSV snapshots. Returns totals and reason counts only.',
    fields: {billing: 'CSV with customer_id,status', access: 'CSV with customer_id,access_status'},
    run({billing,access}) {
      const counts = {match:0, review:0, conflict:0}
      const reasons = Object.create(null)
      const rows = reconcile(billing,access)
      for (const {kind,title} of rows) {
        counts[kind]++
        reasons[title] = (reasons[title] || 0) + 1
      }
      return {total:rows.length, counts, reasons}
    }
  },
  signofflink: {
    description: 'Check a saved review for internal consistency and summarize its latest stage. Does not authenticate signers.',
    fields: {snapshot:'An exported SignOffLink JSON review serialized as text'},
    async run({snapshot}) {
      const doc = await globalThis.Sign.parse(snapshot)
      return {state:globalThis.Sign.state(doc), version:doc.versions.length,
        stages:doc.roles.length, replies:doc.versions.at(-1).responses.length}
    }
  },
  csvdiff: {
    description: 'Compare two CSVs by a shared key. Return change counts and up to 50 row references without values.',
    fields: {before:'Original CSV text', after:'New CSV text', key:'Shared key column name'},
    run(args) {
      const {counts,events,truncated} = compare(args)
      return {counts, events:events.slice(0,50).map(({kind,beforeRow,afterRow})=>({kind,beforeRow,afterRow})),
        truncated:Boolean(truncated || events.length>50)}
    }
  }
}

export const tools = Object.entries(definitions).map(([name,{description,fields}])=>({
  name, description,
  inputSchema:{
    type:'object',
    properties:Object.fromEntries(Object.entries(fields).map(([key,description])=>
      [key,{type:'string',minLength:1,maxLength:key==='key'?128:fieldLimit,description}])),
    required:Object.keys(fields), additionalProperties:false
  },
  annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false}
}))

export const record = value => value !== null && typeof value==='object' && !Array.isArray(value)

export async function invoke(name,args) {
  const tool = tools.find(t=>t.name===name)
  if (!tool) throw new Error('Unknown tool. Choose plandiff, signofflink or csvdiff.')
  const keys = tool.inputSchema.required
  if (!record(args) || Object.keys(args).length!==keys.length ||
    keys.some(k=>!Object.hasOwn(args,k) || typeof args[k]!=='string' || !args[k].trim() ||
      Buffer.byteLength(args[k])>fieldLimit || (k==='key' && args[k].length>128) || /\p{Cs}/u.test(args[k]))) {
    throw new Error('Supply only nonempty UTF-8 text fields up to 512 KiB each ('+keys.join(', ')+'). Limit key to 128 characters.')
  }
  // Never surface a parser exception containing submitted content to the client.
  try { return await definitions[name].run(args) }
  catch {
    throw new Error({
      plandiff:'Check CSV headers, customer IDs, amounts and row widths. See API.md.',
      signofflink:'Review failed consistency checks. Use an original SignOffLink JSON export.',
      csvdiff:'Check the shared key, CSV headers, row widths and size limits. See API.md.'
    }[name])
  }
}
