import assert from 'node:assert/strict'
import { compare } from './engines/csvdiff.mjs'

const diff = (before, after = 'sku,v', key = 'sku') => compare({before, after, key})
const report = diff(
  '\uFEFF sku ,v\r\n secret ,before-value\r\n007,"a, b ""quote""\r\nline"\r\n7,X\rduplicate-secret,1\rduplicate-secret,2\r\n ,blank\r\n\r\nlast,L',
  'v,sku\n"after-value",secret\n"a, b ""quote""\nline",007\nX,duplicate-secret\nx,extra\nL,last\nL,last\n'
)
assert.deepEqual(report, {
  counts:{before:7,after:6,added:1,removed:1,changed:1,unchanged:1,duplicate:4,blank:1,ambiguous:2},
  events:[
    {kind:'removed',beforeRow:4},
    {kind:'duplicate',beforeRow:5},
    {kind:'duplicate',beforeRow:6},
    {kind:'blank',beforeRow:7},
    {kind:'ambiguous',beforeRow:9},
    {kind:'changed',beforeRow:2,afterRow:2,columns:['v']},
    {kind:'ambiguous',afterRow:4},
    {kind:'added',afterRow:5},
    {kind:'duplicate',afterRow:6},
    {kind:'duplicate',afterRow:7}
  ],
  truncated:false
})
assert.doesNotMatch(JSON.stringify(report), /secret|before-value|after-value/)
assert.equal(diff('sku,v\n1,1', 'sku,v\n1, 1').counts.changed,1)
assert.equal(diff('sku,v\n1,2', 'sku,v\n01,2').counts.removed,1)
assert.equal(diff('sku,v\n1,', 'v,sku\n,1').counts.unchanged,1)
assert.equal(diff('sku\n""', 'sku').counts.blank,1)
assert.equal(diff('sku,v\n__proto__,xyz\nconstructor,abc').counts.removed,2)
assert.equal(diff('sku,v\n1,x\n1,x','sku,v\n1,x\n1,x').counts.duplicate,4)
assert.deepEqual(diff('id,"a,b",c\n01,foo,bar','c,id,"a,b"\nx,01,y','id').events[0].columns,['a,b','c'])
assert.deepEqual(diff('sku,v').events,[])
for (const bad of [null, 1, [], {}, '', 'sku', 'v,k', 'sku,', 'sku,v, v ', 'sku,x', 'sku,v\n1',
  'sku,v\n1,x,', 'sku,v\n1,"x', 'sku,v\n1,"x"y','sku,v\n1,ab"c','sku,v\n1,\0','sku,v\n1,\uD800',
  'sku,v\n1,\uFFFD', 'sku,v\n1,'+'x'.repeat(16385), 'sku,v\n'+'1,v\n'.repeat(20001),
  'sku,v\n'+'a'.repeat(524289), 'sku,v\n'+'雪'.repeat(175000), 'sku,'+'a,'.repeat(128)+'b']) {
  assert.throws(() => diff(bad))
}
assert.throws(() => diff('sku,v\nprivate-sku,"junk"x'), e => !/private|junk/.test(e.message))
assert.throws(() => compare(null))
assert.throws(() => diff('sku,v', 'sku,v', ' '))
assert.throws(() => diff('sku,v', 'sku,v', '\uDFFF'))
const many = diff('sku,v\n'+Array.from({length:20000},(_,i) => i+',X').join('\n'))
assert.equal(many.events.length,200)
assert.equal(many.counts.removed,20000)
assert.equal(many.truncated,true)
const wide = 'sku,' + Array.from({length:127},(_,i) => i+'雪'.repeat(120)).join(',')
const big = x => wide + '\n' + [1,2,3].map(i => i+(','+x).repeat(127)).join('\n')
const bounded = diff(big('A'),big('B'))
assert.ok(Buffer.byteLength(JSON.stringify(bounded)) <= 65536)
assert.equal(bounded.counts.changed,3)
assert.equal(bounded.truncated,true)
assert.equal(bounded.events.length,1)
console.log('PASS CSV matching, duplicate quarantine, logical rows, redaction, malformed CSV, width and byte limits')
