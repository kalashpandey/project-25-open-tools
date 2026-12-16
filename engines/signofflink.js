/* Offline copy review. Hashes detect mixed versions and accidental edits.
   Anyone holding a link can answer it. There is no identity verification. */
(() => {
  'use strict'
  const enc = new TextEncoder()
  const dec = new TextDecoder('utf-8', {fatal:true})
  const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')
  const id = () => hex(crypto.getRandomValues(new Uint8Array(16)))
  const digest = async (...args) => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(JSON.stringify(args)))))
  const pack = value => btoa(String.fromCharCode(...enc.encode(JSON.stringify(value))))
    .replaceAll('+','-').replaceAll('/','_').replace(/=+$/, '')
  const check = (valid, message = 'Invalid review data. Use an original SignOffLink file or code.') => {
    if (!valid) throw new Error(message)
  }
  function unpack(s, limit) {
    check(typeof s === 'string' && s.length <= limit && /^[a-zA-Z0-9_-]+$/.test(s),
      'Paste the complete code without spaces.')
    try {
      const raw = atob(s.replaceAll('-','+').replaceAll('_','/'))
      const result = JSON.parse(dec.decode(Uint8Array.from(raw, c => c.charCodeAt(0))))
      check(pack(result) === s)
      return result
    } catch {
      throw new Error('Incomplete or invalid data. Copy the full link or reply code again.')
    }
  }
  function shape(obj, keys) {
    const list = keys.split(' ')
    check(obj && typeof obj === 'object' && !Array.isArray(obj) &&
      Object.keys(obj).length === list.length && list.every(k => Object.hasOwn(obj,k)))
  }
  function text(value, max, label, optional = false, multi = false) {
    check(typeof value === 'string' && value.length <= max && (optional || /[^\s\p{Cf}]/u.test(value)) &&
      !/[\x00-\x09\x0b-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069\p{Cs}]/u.test(value) &&
      (multi || !value.includes('\n')), label + ' must contain valid text up to ' + max + ' characters.')
  }
  const token = s => check(typeof s === 'string' && /^[0-9a-f]{32}$/.test(s))
  const hash = s => check(typeof s === 'string' && /^[0-9a-f]{64}$/.test(s))
  const range = (x, max) => check(Number.isInteger(x) && x >= 1 && x <= max)
  function decisionFields(decision,note) {
    check(decision === 'approve' || decision === 'changes','Choose a review decision.')
    text(note,300,decision === 'changes' ? 'A change request' : 'Note',decision === 'approve',true)
  }
  function header(title,roles) {
    text(title,70,'Title')
    check(Array.isArray(roles) && roles.length >= 1 && roles.length <= 3,'Choose one to three review roles.')
    for (const r of roles) text(r,30,'Role')
    check(new Set(roles.map(r=>r.trim().normalize('NFKC').toLowerCase())).size === roles.length,'Use distinct reviewer roles.')
  }
  const versionKey = (title, copy, version, nonce) => digest('version1',title,copy,version,nonce)
  const stageKey = (v,role,stage,total,prior) => digest('stage1',v.hash,role,stage,total,prior)
  const versionNonce = (d,seed) => digest('scope1',d.id,d.roles,seed,d.versions.at(-1)?.responses.at(-1)?.receipt || d.versions.at(-1)?.hash || '')
  async function append(d,copy,seed) {
    text(copy,800,'Copy',false,true)
    check(d.versions.length < 30,'This review has reached 30 versions. Start a new review.')
    check(d.versions.at(-1)?.copy !== copy,'Change the copy before creating a new version.')
    const nonce = await versionNonce(d,seed)
    const key = await versionKey(d.title,copy,d.versions.length+1,nonce)
    d.versions.push({copy,seed,hash:key,responses:[]})
    return d
  }
  async function create(title,copy,roles) {
    header(title,roles)
    return append({id:id(),title,roles:[...roles],versions:[]},copy,id())
  }
  function state(d) {
    const responses = d.versions.at(-1).responses
    if (responses.at(-1)?.decision === 'changes') return 'changes'
    return responses.length === d.roles.length ? 'approved' : 'waiting'
  }
  async function current(d) {
    check(state(d)==='waiting','This version is closed. Create a new revision to collect more decisions.')
    const v = d.versions.at(-1)
    const prior = v.responses.at(-1)?.receipt || ''
    const stage = v.responses.length+1, role=d.roles[stage-1], total=d.roles.length
    const key = await stageKey(v,role,stage,total,prior)
    return {stage,role,total,prior,key}
  }
  async function parse(s) {
    check(typeof s==='string' && s.length<=524288 && enc.encode(s).length<=524288,'Use a review file up to 512 KiB.')
    let raw
    try { raw = JSON.parse(s) } catch { throw new Error('Choose a valid SignOffLink JSON review.') }
    shape(raw,'id title roles versions')
    token(raw.id)
    header(raw.title,raw.roles)
    check(Array.isArray(raw.versions))
    range(raw.versions.length,30)
    const d = {id:raw.id,title:raw.title,roles:raw.roles,versions:[]}
    for (const v of raw.versions) {
      shape(v,'copy seed hash responses')
      token(v.seed)
      await append(d,v.copy,v.seed)
      const canonical = d.versions.at(-1)
      check(canonical.hash===v.hash,'Copy or version details were altered. Restore the original review.')
      check(Array.isArray(v.responses) && v.responses.length<=d.roles.length)
      for (const r of v.responses) {
        shape(r,'decision note at receipt')
        decisionFields(r.decision,r.note)
        check(typeof r.at==='string' && r.at.length===24 && Number.isFinite(Date.parse(r.at)) && new Date(r.at).toISOString()===r.at)
        const {key} = await current(d)
        check(r.receipt===await digest('receipt1',key,r.decision,r.note,r.at),'Saved response does not match this review.')
        canonical.responses.push(r)
      }
    }
    return d
  }
  const verified = d => parse(JSON.stringify(d))
  async function revise(doc,copy) { return append(await verified(doc),copy,id()) }
  async function link(doc) {
    const d = await verified(doc), v = d.versions.at(-1)
    const info = await current(d)
    const nonce = await versionNonce({...d,versions:d.versions.slice(0,-1)},v.seed)
    return location.origin + location.pathname + '#' + pack({title:d.title,copy:v.copy,version:d.versions.length,nonce,hash:v.hash,...info})
  }
  async function checkedRequest(r) {
    shape(r,'title copy version nonce hash stage role total prior key')
    text(r.title,70,'Title')
    text(r.copy,800,'Copy',false,true)
    text(r.role,30,'Role')
    range(r.version,30);range(r.total,3);range(r.stage,r.total)
    hash(r.nonce)
    if (r.stage===1) check(r.prior==='')
    else hash(r.prior)
    check(r.hash===await versionKey(r.title,r.copy,r.version,r.nonce) &&
      r.key===await stageKey(r,r.role,r.stage,r.total,r.prior),'This link changed. Ask for a fresh review link.')
    return r
  }
  async function request(fragment) {
    check(typeof fragment==='string' && fragment.startsWith('#'),'Use the complete review link.')
    return checkedRequest(unpack(fragment.slice(1),6400))
  }
  async function reply(r,decision,note='') {
    const {key} = await checkedRequest(r)
    decisionFields(decision,note)
    const flag = decision==='approve'?1:0
    return pack([flag,note,await digest('reply1',key,flag,note)])
  }
  async function readReply(d,code) {
    const {key,stage,role} = await current(d)
    check(typeof code==='string')
    const a = unpack(code.trim(),1800)
    check(Array.isArray(a) && a.length===3 && (a[0]===0 || a[0]===1))
    const [flag,note,proof] = a
    const decision=flag?'approve':'changes'
    decisionFields(decision,note)
    check(proof===await digest('reply1',key,flag,note),'This reply does not match the current stage and version. Check for a duplicate or outdated link.')
    return {decision,note,stage,role,key}
  }
  async function preview(doc,code) { return readReply(await verified(doc),code) }
  async function apply(doc,code) {
    const d = await verified(doc)
    const {decision,note,key} = await readReply(d,code)
    const at = new Date().toISOString()
    const receipt = await digest('receipt1',key,decision,note,at)
    d.versions.at(-1).responses.push({decision,note,at,receipt})
    return d
  }
  globalThis.Sign = Object.freeze({create,revise,link,request,reply,preview,apply,parse,state})
})()
