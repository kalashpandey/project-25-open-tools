import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import fs from 'node:fs'
import {checkOpenApi} from './engines/openapicheck.mjs'

const synStripe = 'sk_live_' + '9876543210abcdef1234'
const synJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890'

const dirtyYaml = `\uFEFF# Dirty OpenAPI 3.0.3 spec
openapi: "3.0.3"
info:
  title: ""
  description: "password: required for user login"
servers:
  - url: http://api.example.invalid/v1?api_key=real_url_secret_12345
components:
  securitySchemes:
    SENSITIVE_BASIC:
      type: http
      scheme: basic
    SENSITIVE_QUERY_KEY:
      type: apiKey
      in: query
      name: api_key
    SENSITIVE_OAUTH:
      type: oauth2
      flows:
        implicit:
          authorizationUrl: http://auth.example.invalid/oauth/authorize
          scopes: {}
  schemas:
    SENSITIVE_INPUT:
      type: object
      additionalProperties: true
      properties:
        secret_note:
          type: string
        tags:
          type: array
          items:
            type: string
        api_token:
          type: string
          maxLength: 64
          example: "real_example_token_98765"
paths:
  /SENSITIVE_ADMIN:
    post:
      security:
        - {}
      parameters:
        - name: password
          in: query
          schema:
            type: string
            maxLength: 64
      requestBody:
        content:
          "*/*":
            schema:
              $ref: "#/components/schemas/SENSITIVE_INPUT"
      responses:
        "200":
          description: "Bearer ${synJwt}"
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/DOES_NOT_EXIST"
  /SENSITIVE_PUBLIC_WRITE:
    delete:
      security: []
      x-api-key: "${synStripe}"
      responses:
        "204":
          description: "Deleted"
`

const res = checkOpenApi({spec: dirtyYaml})
assert.equal(res.counts.pathsChecked, 2)
assert.equal(res.counts.operationsChecked, 2)
assert.equal(res.counts.schemasChecked, 1)
assert.equal(res.counts.valid, 2)
assert.equal(res.counts.invalid, 1)
assert.ok(res.counts.warnings >= 10)
assert.equal(res.counts.insecureTransport, 2)
assert.equal(res.counts.missingAuth, 2)
assert.equal(res.counts.weakAuth, 3)
assert.equal(res.counts.sensitiveParam, 1)
assert.equal(res.counts.secretExposed, 4)
assert.ok(res.counts.schemaHygiene >= 4)
assert.equal(res.counts.missingMetadata, 4)
assert.equal(res.truncated, false)
assert.doesNotMatch(
  JSON.stringify(res),
  /SENSITIVE|example\.invalid|sk_live_|eyJhbGci|real_url_secret|real_example_token|DOES_NOT_EXIST|api_key_in_query.*api_key_in_query|secret_note|api_token|"password"|"api_key"/
)

// Verify clean hardened OpenAPI 3.1.0 YAML
const cleanYaml = `---
openapi: "3.1.0"
info:
  title: Clean Inventory API
  version: "2.1.0"
  description: "Use Authorization: Bearer <token> or password: must be 12+ chars"
servers:
  - url: https://api.example.invalid/v2
  - url: http://127.0.0.1:8080/v2
security:
  - BearerAuth: []
components:
  securitySchemes:
    BearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
  schemas:
    ItemCreate:
      type: object
      additionalProperties: false
      properties:
        id:
          type: string
          format: uuid
        label:
          type: string
          maxLength: 120
        tags:
          type: array
          maxItems: 20
          items:
            type: string
            maxLength: 32
        client_secret:
          type: string
          maxLength: 64
          example: "changeme"
    ItemResponse:
      type: object
      additionalProperties: false
      properties:
        status:
          type: string
          enum: ["ok", "queued"]
paths:
  /health:
    get:
      operationId: getHealth
      security: []
      responses:
        "200":
          description: Healthy
        "500":
          description: Error
  /items:
    post:
      operationId: createItem
      parameters:
        - name: trace_id
          in: header
          schema:
            type: string
            format: uuid
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/ItemCreate"
      responses:
        "201":
          description: Created
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/ItemResponse"
        "400":
          description: Bad Request
        default:
          description: Unexpected error
...
`

const cleanRes = checkOpenApi({spec: cleanYaml})
assert.deepEqual(cleanRes.counts, {
  linesChecked: 80,
  pathsChecked: 2,
  operationsChecked: 2,
  schemasChecked: 2,
  valid: 2,
  invalid: 0,
  warnings: 0,
  insecureTransport: 0,
  missingAuth: 0,
  weakAuth: 0,
  sensitiveParam: 0,
  secretExposed: 0,
  schemaHygiene: 0,
  missingMetadata: 0
})
assert.equal(cleanRes.events.length, 0)

// Swagger 2.0 JSON spec checks
const swagger2Json = JSON.stringify({
  swagger: '2.0',
  info: {title: 'Legacy API', version: '1.0.0'},
  host: 'legacy.example.invalid',
  schemes: ['http', 'https'],
  securityDefinitions: {
    BasicAuth: {type: 'basic'},
    OAuthLegacy: {
      type: 'oauth2',
      flow: 'password',
      tokenUrl: 'https://auth.example.invalid/token'
    }
  },
  paths: {
    '/orders': {
      post: {
        operationId: 'createOrder',
        consumes: ['*/*'],
        parameters: [
          {name: 'body', in: 'body'},
          {name: 'credit_card', in: 'query', type: 'string'}
        ],
        responses: {
          '200': {description: 'OK'},
          '400': {description: 'Bad'}
        }
      }
    }
  }
})

const swRes = checkOpenApi({spec: swagger2Json})
assert.equal(swRes.counts.pathsChecked, 1)
assert.equal(swRes.counts.operationsChecked, 1)
assert.equal(swRes.counts.valid, 1)
assert.equal(swRes.counts.invalid, 0)
assert.equal(swRes.counts.insecureTransport, 1)
assert.equal(swRes.counts.weakAuth, 2)
assert.equal(swRes.counts.missingAuth, 1)
assert.equal(swRes.counts.sensitiveParam, 1)
assert.ok(swRes.counts.schemaHygiene >= 2)
assert.doesNotMatch(JSON.stringify(swRes), /legacy\.example|BasicAuth|OAuthLegacy|createOrder|credit_card/)

// Structural errors
const brokenSpec = `openapi: "1.2.3"
paths:
  not-starting-with-slash:
    get: {}
  /missing-resp:
    get:
      operationId: missingResp
`
const brokenRes = checkOpenApi({spec: brokenSpec})
assert.ok(brokenRes.counts.invalid >= 4)
assert.ok(brokenRes.events.some(e => e.flags.includes('unsupported_spec_version')))
assert.ok(brokenRes.events.some(e => e.flags.includes('missing_info')))
assert.ok(brokenRes.events.some(e => e.flags.includes('invalid_path_key')))
assert.ok(brokenRes.events.some(e => e.flags.includes('missing_responses')))

// Truncation (>50 events)
const manyPaths = ['openapi: "3.0.3"', 'info:', '  title: Many', '  version: "1.0.0"', 'paths:']
for (let i = 1; i <= 60; i++) {
  manyPaths.push(`  /p${i}:`, '    get:', '      responses:', '        "200":', '          description: ok')
}
const truncRes = checkOpenApi({spec: manyPaths.join('\n')})
assert.equal(truncRes.counts.pathsChecked, 60)
assert.equal(truncRes.counts.operationsChecked, 60)
assert.equal(truncRes.events.length, 50)
assert.equal(truncRes.truncated, true)

// Invalid inputs / error guards
for (const bad of [
  '',
  '   ',
  '[]',
  '- just a list',
  'openapi: "3.0.3"\n\tbad: indent',
  'openapi: "3.0.3\ninfo:\n  title: unclosed',
  'openapi: "3.0.3"\n---\nopenapi: "3.0.3"',
  'x'.repeat(524289)
]) {
  assert.throws(() => checkOpenApi({spec: bad}))
}

// Synthetic example via CLI
const exampleJson = fs.readFileSync(new URL('./examples/openapicheck.json', import.meta.url), 'utf8')
const cliOut = spawnSync(process.execPath, ['cli.mjs', 'openapicheck'], {
  input: exampleJson,
  encoding: 'utf8'
})
assert.equal(cliOut.status, 0, cliOut.stderr)
const parsedCli = JSON.parse(cliOut.stdout)
assert.equal(parsedCli.counts.pathsChecked, 1)
assert.equal(parsedCli.counts.operationsChecked, 1)
assert.equal(parsedCli.counts.schemasChecked, 1)
assert.equal(parsedCli.counts.insecureTransport, 1)
assert.equal(parsedCli.counts.weakAuth, 1)
assert.equal(parsedCli.counts.missingAuth, 1)
assert.equal(parsedCli.counts.sensitiveParam, 1)
assert.doesNotMatch(cliOut.stdout, /DemoItemInput|LegacyKey|api\.example|items|"token"|"api_key"/)

console.log('PASS openapicheck unit, YAML/JSON, Swagger 2.0, redaction, truncation, error guard, and CLI tests')
