// Generate an offline demo from the tested comparison engine.
import {readFileSync, writeFileSync} from 'node:fs'
import {createHash} from 'node:crypto'
const file = name => new URL(name, import.meta.url)
const read = name => readFileSync(file(name), 'utf8').replace(/\r\n?/g, '\n')
const hash = text => createHash('sha256').update(text).digest('base64')
const script = read('../engines/csvdiff.mjs') + '\n' + read('view.mjs')
const css = read('style.css')
if (/<\/script/i.test(script) || /<\/style/i.test(css)) throw Error('Unexpected closing tag in inline resource')
const html = read('template.html')
  .replace('SCRIPT_HASH',hash(script)).replace('STYLE_HASH',hash(css))
  .replace('/*STYLE*/',()=>css).replace('/*SCRIPT*/',()=>script)
writeFileSync(file('index.html'),html)
