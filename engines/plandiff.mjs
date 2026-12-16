// Compare two snapshots locally. No external requests, persistence, or account changes.
// Limit retained fields to the join key, known states and an explicit monthly value.
// Headers ignore case, outer whitespace and differences between spaces, hyphens and underscores.
const IDS = ['stripe_customer_id', 'customer_id', 'customer_id_(customer)']
const BILLING = ['status', 'subscription_status']
const ACCESS = ['app_access_status', 'access_status']
const BILL_STATES = new Set(['active','trialing','canceled','unpaid','past_due','paused','incomplete','incomplete_expired'])
const PAID = new Set(['active','pro','paid','premium','granted','enabled'])
const FREE = new Set(['inactive','free','revoked','disabled','none'])
const SPECIAL = new Set(['comped','complimentary','lifetime','grace_period','grace','manual','exception','trial','trialing'])
const normalize = s => s.trim().toLowerCase().replace(/[ _-]+/g,'_')
const currencies = typeof Intl.supportedValuesOf === 'function' ? new Set(Intl.supportedValuesOf('currency')) : null
function fail(source, line, message) {
  throw new Error(source+' CSV, line '+line+': '+message)
}

// Track physical line numbers, including embedded CR/LF in quoted fields.
// Yield records incrementally to avoid retaining unneeded Stripe export columns.
function* records(input, source) {
  if (typeof input !== 'string') fail(source,1,'Choose a UTF-8 CSV file.')
  if (input.length > 5242880 || new TextEncoder().encode(input).length > 5242880)
    fail(source,1,'File exceeds 5 MiB. Export a smaller snapshot.')
  const text = input.replace(/^\uFEFF/,'')
  let line=1, start=1, cols=[], value='', quoted=false, closed=false, started=false
  function field(){
    if(cols.length >= 256) fail(source,start,'Too many columns. Keep at most 256.')
    cols.push(value.trim())
    value=''
    closed=false
  }
  for(let i=0;i<text.length;i++){
    const ch=text[i]
    if(ch==='\0' || ch==='\uFFFD') fail(source,line,'Invalid text. Re-export as UTF-8.')
    if(ch==='\r'||ch==='\n'){
      if(ch==='\r' && text[i+1]==='\n') i++
      line++
      if(quoted) value+='\n'
      else {
        if(started) {field(); yield {line:start,cols}}
        start=line
        cols=[]
        started=false
      }
      continue
    }
    started=true
    if(quoted){
      if(ch!=='"') value+=ch
      else if(text[i+1]==='"') { value+='"'; i++ }
      else {quoted=false; closed=true}
    } else if(ch===',') field()
    else if(closed) fail(source,line,'Unexpected text after a closing quote.')
    else if(ch==='"'){
      if(value) fail(source,line,'Quote found inside an unquoted field.')
      quoted=true
    } else value+=ch
    if(value.length>65536) fail(source,start,'Field exceeds 65,536 characters.')
  }
  if(quoted) fail(source,start,'Unclosed quoted field.')
  if(started){field(); yield {line:start,cols}}
}

function read(input, billing) {
  const source=billing?'Billing':'Access'
  const data=new Map()
  let headers, key, state, amount, currency, count=0
  for(const {line,cols} of records(input,source)){
    const error=message=>fail(source,line,message)
    if(!headers){
      headers=cols.map(normalize)
      if(headers.includes('') || new Set(headers).size!==headers.length)
        error('Use unique, nonempty column names.')
      function required(keys,hint){
        const found=headers.filter(name=>keys.includes(name))
        if(found.length!==1) error('Include exactly one '+hint+' column.')
        return headers.indexOf(found[0])
      }
      key=required(IDS,'customer_id or stripe_customer_id')
      state=required(billing?BILLING:ACCESS,billing?'status or subscription_status':'app_access_status or access_status')
      amount=headers.indexOf('monthly_amount')
      currency=headers.indexOf('currency')
      continue
    }
    if(++count>25000) error('More than 25,000 data rows. Reduce the export size.')
    if(cols.length!==headers.length) error('Row width differs from the header. Check commas and quoting.')
    const id=cols[key]
    if(!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/.test(id) ||
       /^(?:[srp]k_(?:test|live)_|whsec_|sk-|gh[pousr]_|eyJ|[0-9-]{13,}$)/i.test(id))
      error('Use an opaque customer ID, not an email address, credential or payment number.')
    if(data.has(id)){data.set(id,{state:'multiple'});continue}
    let tag=normalize(cols[state])
    if(billing && tag==='cancelled') tag='canceled'
    if(billing ? !BILL_STATES.has(tag) : !PAID.has(tag) && !FREE.has(tag) && !SPECIAL.has(tag)) tag='unknown'
    const row={state:tag,amount:null,currency:null}
    // Stripe's generic Amount can be an annual price, a line item or a minor-unit number.
    if(billing && amount!==-1 && cols[amount]!==''){
      const code=cols[currency]?.toUpperCase() || ''
      if(!/^[A-Z]{3}$/.test(code) || (currencies && !currencies.has(code)))
        error('Provide a three-letter currency code for each monthly_amount, or omit monthly_amount.')
      if(!/^\d{1,9}(?:\.\d{1,3})?$/.test(cols[amount]))
        error('Use a nonnegative monthly_amount in major units with up to three decimals and no separators.')
      row.amount=Number(cols[amount])
      row.currency=code
    }
    data.set(id,row)
  }
  if(!headers) fail(source,1,'Missing header and data.')
  if(!count) fail(source,1,'Add at least one data row below the header.')
  return data
}

function assess(status,access){
  if(status==='multiple'||access==='multiple')
    return ['review','Duplicate customer','At least one snapshot contains multiple rows for this ID.','Check overlapping plans and select the correct entitlement before comparing.']
  if(status==='missing')
    return ['review','Missing billing row','Only the access snapshot contains this ID.','Check the billing export filters, customer mapping and complimentary plans.']
  if(access==='missing')
    return ['review','Missing access row','Only the billing snapshot contains this ID.','Confirm the app export covers this customer and uses the same identifier.']
  if(status==='unknown'||access==='unknown')
    return ['review','Unmapped status','A status is blank or outside the supported vocabulary.','Confirm how the app and billing statuses map to this plan.']
  if(SPECIAL.has(access))
    return ['review','Access exception','An exception or app-specific trial may override the standard policy.','Check the agreement, end date and any manual grants.']
  if(status==='past_due')
    return ['review','Payment overdue','Collection may be retried and a grace period may apply.','Check the latest invoice, retry schedule and grace policy.']
  if(status==='paused'||status.startsWith('incomplete'))
    return ['review','Subscription on hold','A pause or incomplete setup needs a policy decision.','Confirm the latest invoice, activation policy and effective dates.']
  const eligible=status==='active'||status==='trialing'
  if(!eligible && PAID.has(access))
    return ['conflict','Access still enabled','Access appears enabled despite a canceled or unpaid subscription.','Confirm service dates, other plans, exceptions and the latest access update.']
  if(eligible && FREE.has(access))
    return ['conflict','Access not enabled','A current subscription or trial has no corresponding paid access.','Check trial policy, customer mapping and the latest provisioning update.']
  return ['match','Statuses align','The two snapshots agree under the standard access policy.','No discrepancy in these fields. Invoice settlement is not verified.']
}

export function reconcile(billingCSV,accessCSV){
  const bills=read(billingCSV,true), accessRows=read(accessCSV,false)
  const result=[]
  for(const id of new Set([...bills.keys(),...accessRows.keys()])){
    const bill=bills.get(id)
    const status=bill?.state??'missing', access=accessRows.get(id)?.state??'missing'
    const [kind,title,reason,action]=assess(status,access)
    const amount=kind==='review'?null:bill.amount
    const currency=kind==='review'?null:bill.currency
    result.push({id,status,access,kind,title,reason,action,amount,currency})
  }
  return result
}
