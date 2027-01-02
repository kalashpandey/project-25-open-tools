#!/usr/bin/env node
import {decode,invoke,limit} from './tools.mjs'

async function input() {
  const bytes = Buffer.alloc(limit)
  let length = 0
  for await (const part of process.stdin) {
    if (length + part.length > limit) throw new Error('Input exceeds 2 MiB.')
    length += part.copy(bytes,length)
  }
  try { return decode(bytes.subarray(0,length)) }
  catch { throw new Error('Expected one UTF-8 JSON object on stdin.') }
}

const usage = 'Usage: node cli.mjs <plandiff|signofflink|csvdiff|pilotzero|demozero|envdiff|webhookcheck|headercheck|leakcheck|croncheck|dockercheck|pkgcheck|workflowcheck|composecheck|nginxcheck|sqlcheck|k8scheck|tfcheck|openapicheck|iamcheck|sshcheck|systemdcheck|graphqlcheck|dnscheck> < input.json'
if (process.argv[2]==='--help') console.log(usage)
else if (process.argv.length!==3 || process.stdin.isTTY) {
  console.error(usage)
  process.exitCode = 2
} else {
  try { console.log(JSON.stringify(await invoke(process.argv[2],await input()))) }
  catch (error) {
    console.error(JSON.stringify({error:error.message}))
    process.exitCode = 1
  }
}
