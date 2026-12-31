import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import fs from 'node:fs'
import {checkIam} from './engines/iamcheck.mjs'

const synStripe = 'sk_live_' + '9876543210abcdef1234'

const dirtyPolicy = `\uFEFF{
  "Version": "2008-10-17",
  "Statement": [
    {
      "Sid": "SENSITIVE_ADMIN_SID",
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    },
    {
      "Sid": "SENSITIVE_ADMIN_SID",
      "Effect": "Allow",
      "Action": ["iam:PassRole", "iam:CreatePolicyVersion", "secretsmanager:GetSecretValue"],
      "Resource": "*"
    },
    {
      "Sid": "SENSITIVE_PUBLIC_SID",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::SENSITIVE_BUCKET/*"
    },
    {
      "Sid": "SENSITIVE_SERVICE_SID",
      "Effect": "Allow",
      "Principal": {"Service": "events.amazonaws.com"},
      "Action": "sts:AssumeRole"
    },
    {
      "Sid": "SENSITIVE_DESTRUCTIVE_SID",
      "Effect": "Allow",
      "Action": "s3:DeleteBucket",
      "Resource": "*",
      "Condition": {
        "Bool": {"aws:SecureTransport": "false"},
        "StringLike": {"aws:PrincipalArn": "*"},
        "StringEquals": {"aws:RequestedRegion": "${synStripe}"}
      }
    },
    {
      "Sid": "SENSITIVE_NOT_ACTION_SID",
      "Effect": "Allow",
      "NotAction": "iam:*",
      "NotResource": "arn:aws:s3:::SENSITIVE_SAFE/*"
    },
    {
      "Sid": "SENSITIVE_STRUCTURAL_ERR",
      "Effect": "Maybe",
      "Action": []
    }
  ]
}`

const res = checkIam({policy: dirtyPolicy})
assert.equal(res.counts.policiesChecked, 1)
assert.equal(res.counts.statementsChecked, 7)
assert.equal(res.counts.valid, 0)
assert.ok(res.counts.invalid >= 1)
assert.ok(res.counts.warnings >= 6)
assert.ok(res.counts.wildcardAdmin >= 3)
assert.ok(res.counts.privilegeEscalation >= 3)
assert.ok(res.counts.publicExposure >= 2)
assert.ok(res.counts.weakCondition >= 2)
assert.ok(res.counts.secretExposed >= 1)
assert.ok(res.counts.policyHygiene >= 2)

const allFlags = res.events.flatMap(e => e.flags)
for (const expectedFlag of [
  'deprecated_version',
  'admin_wildcard',
  'duplicate_sid',
  'privilege_escalation_action',
  'broad_passrole',
  'secret_read_wildcard',
  'public_principal',
  'missing_confused_deputy_guard',
  'insecure_transport_allowed',
  'weak_condition_wildcard',
  'secret_exposed',
  'not_action_allow',
  'not_resource_allow',
  'invalid_effect',
  'missing_action',
  'missing_resource'
]) {
  assert.ok(allFlags.includes(expectedFlag), `Missing expected flag: ${expectedFlag}`)
}

// Verify errors are prioritized before warnings
assert.equal(res.events[0].kind, 'error')
assert.equal(res.events[0].statementIndex, 7)

// Redaction guarantee: never echo Sids, bucket names, secrets, or actions
const serialized = JSON.stringify(res)
assert.doesNotMatch(serialized, /SENSITIVE|sk_live_|events\.amazonaws\.com|DeleteBucket|PassRole/)

// Clean policies: identity, trust with confused-deputy guard, and Deny SecureTransport
const cleanPolicies = JSON.stringify([
  {
    PolicyName: 'SENSITIVE_CFN_NAME',
    PolicyDocument: {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'ScopedS3Read',
          Effect: 'Allow',
          Action: ['s3:GetObject'],
          Resource: ['arn:aws:s3:::app-assets-demo/*'],
          Condition: {
            StringEquals: {'aws:PrincipalOrgID': 'o-demo12345'}
          }
        },
        {
          Sid: 'DenyInsecureTransport',
          Effect: 'Deny',
          Principal: '*',
          Action: 's3:*',
          Resource: 'arn:aws:s3:::app-assets-demo/*',
          Condition: {
            Bool: {'aws:SecureTransport': 'false'}
          }
        },
        {
          Sid: 'ScopedPassRole',
          Effect: 'Allow',
          Action: 'iam:PassRole',
          Resource: 'arn:aws:iam::000000000000:role/demo-worker',
          Condition: {
            StringEquals: {'iam:PassedToService': 'lambda.amazonaws.com'}
          }
        }
      ]
    }
  },
  {
    Version: '2012-10-17',
    Statement: {
      Sid: 'AllowLambdaAssumeWithSource',
      Effect: 'Allow',
      Principal: {Service: 'lambda.amazonaws.com'},
      Action: 'sts:AssumeRole',
      Condition: {
        StringEquals: {'aws:SourceAccount': '000000000000'},
        ArnLike: {'aws:SourceArn': 'arn:aws:lambda:us-east-1:000000000000:function:demo-fn'}
      }
    }
  }
])

const cleanRes = checkIam({policy: cleanPolicies})
assert.equal(cleanRes.counts.policiesChecked, 2)
assert.equal(cleanRes.counts.statementsChecked, 4)
assert.equal(cleanRes.counts.valid, 4)
assert.equal(cleanRes.counts.invalid, 0)
assert.equal(cleanRes.counts.warnings, 0)
assert.deepEqual(cleanRes.events, [])
assert.equal(cleanRes.truncated, false)

// Placeholder in condition value should not trigger secret_exposed
const placeholderPolicy = JSON.stringify({
  Version: '2012-10-17',
  Statement: [{
    Sid: 'PlaceholderDemo',
    Effect: 'Allow',
    Action: 's3:GetObject',
    Resource: 'arn:aws:s3:::demo-bucket/*',
    Condition: {
      StringEquals: {'aws:Referer': '${DEMO_REFERER_PLACEHOLDER}'}
    }
  }]
})
const placeholderRes = checkIam({policy: placeholderPolicy})
assert.equal(placeholderRes.counts.secretExposed, 0)
assert.equal(placeholderRes.counts.valid, 1)

// Unconditional destructive action with Resource: "*"
const destructiveRes = checkIam({
  policy: JSON.stringify({
    Version: '2012-10-17',
    Statement: [{
      Effect: 'Allow',
      Action: 'rds:DeleteDBInstance',
      Resource: '*'
    }]
  })
})
assert.equal(destructiveRes.counts.weakCondition, 1)
assert.ok(destructiveRes.events[0].flags.includes('unconditional_destructive_action'))
assert.ok(destructiveRes.events[0].flags.includes('broad_wildcard_resource'))

// Truncation test (>50 events, complete counts)
const manyStatements = Array.from({length: 55}, (_, idx) => ({
  Sid: `SENSITIVE_${idx}`,
  Effect: 'Allow',
  Action: 's3:*',
  Resource: '*'
}))
const truncRes = checkIam({
  policy: JSON.stringify({Version: '2012-10-17', Statement: manyStatements})
})
assert.equal(truncRes.counts.statementsChecked, 55)
assert.equal(truncRes.counts.warnings, 55)
assert.equal(truncRes.events.length, 50)
assert.equal(truncRes.truncated, true)
assert.doesNotMatch(JSON.stringify(truncRes), /SENSITIVE_/)

// Invalid inputs
for (const bad of ['', '   ', 'not-json', '{}', '[]', '{"foo":"bar"}', '123', 'x\u0000y']) {
  assert.throws(() => checkIam({policy: bad}))
}

// Policy objects with missing/empty Statement report structural error events
const emptyStmtRes = checkIam({policy: '{"Version":"2012-10-17","Statement":[]}'})
assert.equal(emptyStmtRes.counts.invalid, 1)
assert.ok(emptyStmtRes.events[0].flags.includes('missing_statement'))

const missingStmtRes = checkIam({policy: '{"Version":"2012-10-17"}'})
assert.equal(missingStmtRes.counts.invalid, 1)
assert.ok(missingStmtRes.events[0].flags.includes('missing_statement'))

// CLI check on examples/iamcheck.json
const exampleRaw = fs.readFileSync(new URL('./examples/iamcheck.json', import.meta.url), 'utf8')
const cliRun = spawnSync(process.execPath, ['cli.mjs', 'iamcheck'], {
  cwd: new URL('.', import.meta.url),
  input: exampleRaw,
  encoding: 'utf8'
})
assert.ifError(cliRun.error)
assert.equal(cliRun.status, 0, cliRun.stderr)
assert.equal(cliRun.stderr, '')
const cliJson = JSON.parse(cliRun.stdout)
assert.equal(cliJson.counts.statementsChecked, 3)
assert.equal(cliJson.counts.valid, 1)
assert.equal(cliJson.counts.warnings, 2)
assert.equal(cliJson.counts.privilegeEscalation, 2)
assert.equal(cliJson.counts.publicExposure, 1)

console.log('PASS iamcheck unit, AWS IAM/trust/CloudFormation, redaction, truncation, invalid input and CLI tests')
