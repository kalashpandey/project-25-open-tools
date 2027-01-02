import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import fs from 'node:fs'
import {checkGraphql} from './engines/graphqlcheck.mjs'

const synStripe = 'sk_live_' + '9876543210abcdef1234'
const synJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig_synthetic_12345'

const dirtySchema = [
  '\uFEFF# Synthetic dirty GraphQL schema: api_key=' + synStripe,
  'directive @auth on FIELD_DEFINITION',
  'scalar JSON',
  'enum EmptyEnum {}',
  'union EmptyUnion =',
  'type DuplicateType { id: ID! }',
  'type DuplicateType { id: ID! }',
  '',
  'type SENSITIVE_USER {',
  '  id: ID!',
  '  passwordHash: String',
  '  apiKey: String',
  '  friends: [SENSITIVE_USER!]!',
  '  orders: [SENSITIVE_ORDER!]!',
  '  node: MissingExternalType',
  '  legacyField: String @deprecated',
  '  badField',
  '}',
  '',
  'type SENSITIVE_ORDER {',
  '  id: ID!',
  '  items: [SENSITIVE_ITEM!]!',
  '}',
  '',
  'type SENSITIVE_ITEM {',
  '  id: ID!',
  '  owner: SENSITIVE_USER',
  '}',
  '',
  'input SENSITIVE_INPUT {',
  '  payload: JSON',
  `  token: String = "${synJwt}"`,
  '}',
  '',
  'type Query {',
  '  """Expose debug info with Authorization: Bearer ' + synStripe + '"""',
  '  adminUsers: [SENSITIVE_USER!]!',
  '  publicPing: String!',
  '}',
  '',
  'type Mutation {',
  '  updateProfile(input: SENSITIVE_INPUT!): Boolean! @auth',
  '  deleteUser(id: ID!): Boolean!',
  '  createItem(a: String, b: String, c: String, d: String, e: String, meta: JSON): Boolean!',
  '  brokenString: String = "unclosed',
  '}'
].join('\r\n')

const res = checkGraphql({schema: dirtySchema})
assert.ok(res.counts.definitionsChecked >= 10)
assert.ok(res.counts.fieldsChecked >= 15)
assert.ok(res.counts.operationsChecked >= 6)
assert.ok(res.counts.invalid >= 6)
assert.ok(res.counts.authExposure >= 3) // adminUsers, deleteUser, createItem (schema uses @auth)
assert.equal(res.counts.sensitiveFieldExposure, 2) // passwordHash, apiKey
assert.ok(res.counts.dosRisk >= 5) // scalar JSON, input payload JSON, meta JSON, friends cyclic, orders unbounded, items unbounded, adminUsers unbounded
assert.equal(res.counts.secretExposed, 3) // comment, token default, Query description
assert.equal(res.counts.schemaHygiene, 2) // @deprecated without reason, createItem 6 args

const allFlags = res.events.flatMap(e => e.flags)
for (const expected of [
  'invalid_syntax',
  'duplicate_definition',
  'unresolved_type',
  'empty_enum_or_union',
  'unauthenticated_mutation',
  'sensitive_query_exposed',
  'sensitive_field_exposed',
  'unbounded_list_field',
  'cyclic_unbounded_list',
  'permissive_custom_scalar',
  'secret_exposed',
  'missing_deprecation_reason',
  'excessive_inline_args'
]) {
  assert.ok(allFlags.includes(expected), `Missing flag: ${expected}`)
}

// Errors must come before warnings
assert.equal(res.events[0].kind, 'error')

// missing_root_query test
const noQueryRes = checkGraphql({
  schema: 'type Mutation { ping: Boolean! }'
})
assert.equal(noQueryRes.counts.invalid, 1)
assert.ok(noQueryRes.events.some(e => e.kind === 'error' && e.flags.includes('missing_root_query')))

// Redaction guarantee
const serialized = JSON.stringify(res)
assert.doesNotMatch(
  serialized,
  /SENSITIVE|sk_live_|eyJhbGci|passwordHash|apiKey|adminUsers|deleteUser|createItem|EmptyEnum|MissingExternalType/
)

// Clean hardened schema
const cleanSchema = [
  '# Hardened GraphQL SDL',
  'directive @auth on FIELD_DEFINITION | OBJECT',
  'directive @public on FIELD_DEFINITION',
  '',
  'enum Role {',
  '  ADMIN',
  '  MEMBER',
  '}',
  '',
  'type OrderConnection {',
  '  nodes: [Order!]!',
  '  totalCount: Int!',
  '}',
  '',
  'type Order {',
  '  id: ID!',
  '  tags: [String!]!',
  '}',
  '',
  'type User {',
  '  id: ID!',
  '  role: Role!',
  '  orders(first: Int, after: String): OrderConnection!',
  '  friends(limit: Int = 20, offset: Int = 0): [User!]!',
  '  legacyCode: String @deprecated(reason: "Use id instead")',
  '}',
  '',
  'input LoginInput {',
  '  email: String!',
  '  password: String!',
  '  placeholderSecret: String = "changeme"',
  '}',
  '',
  'type Query {',
  '  me: User @auth',
  '  publicStatus: String! @public',
  '}',
  '',
  'extend type Query {',
  '  auditLogs(first: Int): [String!]! @auth',
  '}',
  '',
  'type Mutation {',
  '  login(input: LoginInput!): Boolean! @public',
  '  deleteUser(id: ID!): Boolean! @auth',
  '}'
].join('\n')

const cleanRes = checkGraphql({schema: cleanSchema})
assert.equal(cleanRes.counts.invalid, 0)
assert.equal(cleanRes.counts.warnings, 0)
assert.equal(cleanRes.events.length, 0)
assert.equal(cleanRes.counts.secretExposed, 0)
assert.equal(cleanRes.counts.sensitiveFieldExposure, 0)
assert.equal(cleanRes.counts.dosRisk, 0)
assert.equal(cleanRes.counts.authExposure, 0)

// Truncation test (> 50 events)
const manyFields = ['type User {']
for (let i = 0; i < 60; i++) {
  manyFields.push(`  f${i}: String @deprecated`)
}
manyFields.push('}', 'type Query { u: User }')
const truncRes = checkGraphql({schema: manyFields.join('\n')})
assert.equal(truncRes.truncated, true)
assert.equal(truncRes.events.length, 50)
assert.equal(truncRes.counts.schemaHygiene, 60)

// Rejection tests (comments-only, empty, null byte, > 512 KiB, > 20,000 lines, > 5,000 items)
assert.throws(() => checkGraphql({schema: '# only comments\n# second line\n'}))
assert.throws(() => checkGraphql({schema: '   '}))
assert.throws(() => checkGraphql({schema: 'type Query { ok: String }\0'}))
assert.throws(() => checkGraphql({schema: 'x'.repeat(524289)}))
assert.throws(() => checkGraphql({schema: 'type Query {\n' + '\n'.repeat(20001) + ' ok: String\n}'}))
assert.throws(() => checkGraphql({schema: 'type Query {\n' + '  f: String\n'.repeat(5001) + '}'}))

// CLI test with examples/graphqlcheck.json
const exampleRaw = fs.readFileSync(new URL('./examples/graphqlcheck.json', import.meta.url), 'utf8')
const cliRun = spawnSync(process.execPath, ['cli.mjs', 'graphqlcheck'], {
  input: exampleRaw,
  encoding: 'utf8'
})
assert.equal(cliRun.status, 0, cliRun.stderr)
const cliOut = JSON.parse(cliRun.stdout)
assert.equal(cliOut.counts.definitionsChecked, 4)
assert.equal(cliOut.counts.invalid, 0)
assert.equal(cliOut.counts.sensitiveFieldExposure, 1)
assert.equal(cliOut.counts.dosRisk, 1)
assert.equal(cliOut.counts.authExposure, 2)
assert.equal(cliOut.counts.secretExposed, 0)

console.log('PASS graphqlcheck engine, redaction, auth/dos/type checks, truncation, limits and CLI')
