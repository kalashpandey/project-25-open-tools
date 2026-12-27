import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import {checkNginx} from './engines/nginxcheck.mjs'

const dirtyNginx = `\uFEFF
upstream local_app {
  server 127.0.0.1:3000;
}

server {
  listen 80;
  listen 443 ssl;
  server_name SENSITIVE_DOMAIN.example.invalid;
  server_tokens on;
  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
  ssl_ciphers HIGH:RC4:MD5;
  autoindex on;
  client_max_body_size 0;
  add_header Access-Control-Allow-Origin *;
  add_header Access-Control-Allow-Credentials true;

  location /.env {
    root /srv/SENSITIVE_ROOT;
  }

  location /api {
    proxy_pass http://api.example.invalid;
    proxy_ssl_verify off;
    proxy_set_header Authorization "Bearer sk_live_SENSITIVE_9876543210abcdef";
    set $api_secret "my_real_nginx_secret_123";
  }
}

server {
  listen 80;
  server_name redirect-missing.example.invalid;
  root /var/www/never-repeat;
}
`

const res = checkNginx({config: dirtyNginx})
assert.deepEqual(res.counts, {
  linesChecked: 35,
  blocksChecked: 5,
  directivesChecked: 19,
  valid: 19,
  invalid: 0,
  warnings: 14,
  serverTokensOn: 2,
  weakTls: 2,
  missingTlsRedirect: 1,
  autoindexOn: 1,
  missingSecurityHeaders: 2,
  corsWildcard: 1,
  insecureProxy: 2,
  exposedSensitivePath: 1,
  secretExposed: 2,
  unboundedBody: 1,
  proxyHeaderIssue: 1
})
assert.equal(res.truncated, false)
assert.equal(res.events.length, 14)
assert.doesNotMatch(
  JSON.stringify(res),
  /SENSITIVE|never-repeat|example\.invalid|sk_live_|RC4|MD5|TLSv1\.1|api_secret|my_real_nginx_secret/
)

// Clean hardened Nginx config: redirect server + TLS server + upstream + denied sensitive path + proxy headers + cipher exclusions
const cleanNginx = `
http {
  server_tokens off;
  add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
  add_header X-Content-Type-Options "nosniff" always;
  add_header X-Frame-Options "DENY" always;

  upstream app_backend {
    server 127.0.0.1:3000;
  }

  server {
    listen 80;
    server_name clean.example.invalid;
    location /.well-known/acme-challenge/ {
      root /var/www/certbot;
    }
    location / {
      return 301 https://$host$request_uri;
    }
  }

  server {
    listen 443 ssl;
    server_name clean.example.invalid;
    ssl_certificate /etc/ssl/cert.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5:!RC4;
    client_max_body_size 10m;

    location ~ /\\. {
      deny all;
    }

    location /nginx_status {
      allow 127.0.0.1;
      deny all;
    }

    location / {
      proxy_pass http://app_backend;
      proxy_set_header Host $host;
      proxy_set_header X-Real-IP $remote_addr;
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      proxy_set_header Authorization $http_authorization;
      set $api_secret $env_placeholder;
    }
  }
}
`

const clean = checkNginx({config: cleanNginx})
assert.deepEqual(clean.counts, {
  linesChecked: 50,
  blocksChecked: 9,
  directivesChecked: 24,
  valid: 24,
  invalid: 0,
  warnings: 0,
  serverTokensOn: 0,
  weakTls: 0,
  missingTlsRedirect: 0,
  autoindexOn: 0,
  missingSecurityHeaders: 0,
  corsWildcard: 0,
  insecureProxy: 0,
  exposedSensitivePath: 0,
  secretExposed: 0,
  unboundedBody: 0,
  proxyHeaderIssue: 0
})
assert.equal(clean.events.length, 0)

// Invalid directive args emit invalid_entry without echoing values
const invalidArgs = checkNginx({config: 'server {\n  server_tokens bogus;\n  add_header X-Only-One;\n}\n'})
assert.equal(invalidArgs.counts.invalid, 2)
assert.doesNotMatch(JSON.stringify(invalidArgs), /bogus|X-Only-One/)

// Truncation at 50 events
const manyAutoindex = 'http {\n  server_tokens off;\n' + Array.from({length: 55}, () => '  autoindex on;').join('\n') + '\n}\n'
const trunc = checkNginx({config: manyAutoindex})
assert.equal(trunc.counts.autoindexOn, 55)
assert.equal(trunc.events.length, 50)
assert.equal(trunc.truncated, true)

// Fatal parse / input validation errors
for (const bad of [
  '',
  '   \n# comment only',
  'server { listen 80;',
  'server { listen 80; } }',
  'server { server_name "unclosed; }',
  'server { listen 80 }',
  'not valid nginx text',
  'a\0b'
]) {
  assert.throws(() => checkNginx({config: bad}))
}

// CLI smoke test on examples/nginxcheck.json
const cliRun = spawnSync(
  process.execPath,
  ['cli.mjs', 'nginxcheck', 'extra'],
  {cwd: new URL('.', import.meta.url), input: '', timeout: 15000, encoding: 'utf8'}
)
assert.equal(cliRun.status, 2)

const exampleInput = await import('node:fs').then(fs => fs.readFileSync(new URL('./examples/nginxcheck.json', import.meta.url), 'utf8'))
const cliOk = spawnSync(
  process.execPath,
  ['cli.mjs', 'nginxcheck'],
  {cwd: new URL('.', import.meta.url), input: exampleInput, timeout: 15000, encoding: 'utf8'}
)
assert.equal(cliOk.status, 0, cliOk.stderr)
const parsed = JSON.parse(cliOk.stdout)
assert.equal(parsed.counts.serverTokensOn, 1)
assert.equal(parsed.counts.autoindexOn, 1)
assert.equal(parsed.counts.unboundedBody, 1)
assert.equal(parsed.counts.exposedSensitivePath, 1)
assert.equal(parsed.counts.insecureProxy, 1)
assert.doesNotMatch(cliOk.stdout, /app\.example\.invalid|api\.example\.invalid|\/var\/www/)

console.log('PASS nginxcheck unit, security, redaction, truncation, invalid input and CLI checks')
