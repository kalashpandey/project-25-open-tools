// SPDX-License-Identifier: MIT
// Local AWS IAM / resource / trust JSON policy hygiene & least-privilege checker.
// Parses exported IAM policy JSON in memory and returns redacted counts,
// 1-based line numbers, policy/statement indices, and enum flags without echoing
// policy names, Sids, principals, ARNs, account IDs, actions, resources,
// conditions, or secrets.

const bytes = s => new TextEncoder().encode(s).length
const invalidChars = /[\0\uFFFD\uD800-\uDFFF]/u
const maxBytes = 524288
const maxLines = 20000
const maxStatements = 5000
const maxEvents = 50

const providerKeyRe = /\b(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,})\b/
const pemKeyRe = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/
const jwtRe = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/
const authHeaderRe = /\bAuthorization\s*:\s*(?:Bearer|Basic|Token)\s+([^\s'"]{8,})/i
const bearerTokenRe = /\bBearer\s+(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|[A-Za-z0-9._~+/=-]{16,})/i
const credUriRe = /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|git\+https?|ssh):\/\/([^\s/:@]{1,64}):([^\s/@]{1,128})@[^\s/]+/gi
const inlineCredRe = /(?:^|[\s;|&,?])(?:export\s+)?(?:[A-Za-z0-9_-]*_)?(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|auth_?token|client_?secret|token)\s*=\s*(['"]?)([^\s'",;|&]{6,})\1/gi
const placeholderRe = /^(?:changeme|change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]*|placeholder|example(?:[_-][a-z0-9_-]*)?|sample(?:[_-][a-z0-9_-]*)?|todo|tbd|fixme|redacted|\[redacted\]|\*{3,}|x{4,}|<[^>]{1,64}>|\$\{[^}]{1,128}\}|\$\([^)]{1,128}\)|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]{1,64}\}\}?)$/i

const escalationActionRe = /^iam:(?:createpolicyversion|setdefaultpolicyversion|attachuserpolicy|attachrolepolicy|attachgrouppolicy|putuserpolicy|putrolepolicy|putgrouppolicy|createaccesskey|createloginprofile|updateloginprofile|updateassumerolepolicy|addusertogroup|attach\*|put\*|\*)$/i
const secretReadActionRe = /^(?:secretsmanager:getsecretvalue|secretsmanager:\*|ssm:getparameter(?:s|sbypath)?|ssm:\*|kms:decrypt|kms:\*)$/i
const destructiveActionRe = /^(?:s3:deletebucket|ec2:terminateinstances|rds:deletedbinstance|rds:deletedbcluster|dynamodb:deletetable|kms:schedulekeydeletion|kms:disablekey|cloudtrail:deletetrail|cloudtrail:stoplogging|guardduty:deletedetector)$/i

const restrictingPrincipalConditionKeys = new Set([
  'aws:sourceip',
  'aws:sourcevpc',
  'aws:sourcevpce',
  'aws:sourcearn',
  'aws:sourceaccount',
  'aws:principalorgid',
  'aws:principalorgpaths',
  'aws:principalarn',
  'aws:principalaccount',
  'aws:userid',
  'kms:calleraccount',
  'kms:viaService'.toLowerCase()
])

const confusedDeputyConditionKeys = new Set([
  'aws:sourcearn',
  'aws:sourceaccount',
  'aws:principalorgid',
  'aws:principalorgpaths',
  'aws:sourcevpce',
  'aws:sourcevpc'
])

const wildcardConditionOperators = new Set([
  'stringlike',
  'stringlikeignorecase',
  'arnlike',
  'arnlikeignorecase',
  'foranyvalue:stringlike',
  'forallvalues:stringlike',
  'foranyvalue:arnlike',
  'forallvalues:arnlike'
])

const isPlainObject = value => value !== null && typeof value === 'object' && !Array.isArray(value)

function stripQuotes(value) {
  const trimmed = value.trim()
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
    return trimmed.slice(1, -1)
  }
  return trimmed
}

function isPlaceholder(value) {
  const inner = stripQuotes(String(value)).trim()
  return !inner || placeholderRe.test(inner)
}

function hasSecretInText(text) {
  if (!text || typeof text !== 'string') return false
  if (providerKeyRe.test(text) || pemKeyRe.test(text) || jwtRe.test(text)) return true

  let m
  authHeaderRe.lastIndex = 0
  if ((m = authHeaderRe.exec(text)) !== null && !isPlaceholder(m[1])) return true

  bearerTokenRe.lastIndex = 0
  if ((m = bearerTokenRe.exec(text)) !== null && !isPlaceholder(m[1])) return true

  credUriRe.lastIndex = 0
  while ((m = credUriRe.exec(text)) !== null) {
    if (!isPlaceholder(m[2])) return true
  }

  inlineCredRe.lastIndex = 0
  while ((m = inlineCredRe.exec(text)) !== null) {
    if (!isPlaceholder(m[2])) return true
  }

  return false
}

function scanJsonValueForSecrets(value) {
  if (typeof value === 'string') return hasSecretInText(value)
  if (Array.isArray(value)) return value.some(scanJsonValueForSecrets)
  if (isPlainObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (hasSecretInText(k) || scanJsonValueForSecrets(v)) return true
    }
  }
  return false
}

function toStringArray(value) {
  if (typeof value === 'string') return [value]
  if (Array.isArray(value)) return value.filter(v => typeof v === 'string')
  return null
}

function isWildcardValue(value) {
  const trimmed = value.trim()
  return trimmed === '*' || trimmed === '*:*'
}

function isBroadWildcardResource(value) {
  const trimmed = value.trim()
  return trimmed === '*' || /^arn:[^:]*:\*:\*:\*:(?:\*|\*\/\*)$/i.test(trimmed) || /^arn:[^:]*:\*:\*:\*:\*$/i.test(trimmed)
}

function isServiceWildcardAction(action) {
  const trimmed = action.trim().toLowerCase()
  return /^[a-z0-9-]+:\*$/.test(trimmed)
}

// Lightweight JSON token walker that maps 1-based start lines for top-level
// policies and their Statement entries without exposing any parsed strings.
function locateJsonLines(text) {
  const policyLines = []
  let i = 0
  let line = 1
  const n = text.length

  function skipWs() {
    while (i < n) {
      const c = text[i]
      if (c === '\n') { line++; i++ }
      else if (c === ' ' || c === '\t' || c === '\r') i++
      else break
    }
  }

  function readString() {
    const startLine = line
    i++ // opening "
    let out = ''
    while (i < n) {
      const c = text[i]
      if (c === '\\') {
        i++
        if (i < n) {
          const esc = text[i]
          if (esc === 'n') out += '\n'
          else if (esc === 'r') out += '\r'
          else if (esc === 't') out += '\t'
          else out += esc
          if (esc === '\n') line++
          i++
        }
      } else if (c === '"') {
        i++
        return { value: out, line: startLine }
      } else {
        if (c === '\n') line++
        out += c
        i++
      }
    }
    return { value: out, line: startLine }
  }

  function skipPrimitive() {
    while (i < n) {
      const c = text[i]
      if (c === ',' || c === '}' || c === ']' || c === ' ' || c === '\t' || c === '\r' || c === '\n') break
      i++
    }
  }

  function skipValue() {
    skipWs()
    if (i >= n) return
    const c = text[i]
    if (c === '"') { readString(); return }
    if (c === '{') {
      i++
      skipWs()
      if (text[i] === '}') { i++; return }
      while (i < n) {
        skipWs()
        if (text[i] === '"') readString()
        skipWs()
        if (text[i] === ':') i++
        skipValue()
        skipWs()
        if (text[i] === ',') { i++; continue }
        if (text[i] === '}') { i++; break }
        break
      }
      return
    }
    if (c === '[') {
      i++
      skipWs()
      if (text[i] === ']') { i++; return }
      while (i < n) {
        skipValue()
        skipWs()
        if (text[i] === ',') { i++; continue }
        if (text[i] === ']') { i++; break }
        break
      }
      return
    }
    skipPrimitive()
  }

  function readStatementValue(info) {
    skipWs()
    if (i >= n) return
    if (text[i] === '{') {
      info.statementLines.push(line)
      skipValue()
    } else if (text[i] === '[') {
      i++
      skipWs()
      if (text[i] === ']') { i++; return }
      while (i < n) {
        skipWs()
        info.statementLines.push(line)
        skipValue()
        skipWs()
        if (text[i] === ',') { i++; continue }
        if (text[i] === ']') { i++; break }
        break
      }
    } else {
      skipValue()
    }
  }

  function readPolicyObject() {
    skipWs()
    let info = { policyLine: line, versionLine: line, statementLine: line, statementLines: [] }
    if (text[i] !== '{') {
      skipValue()
      return info
    }
    i++
    skipWs()
    if (text[i] === '}') { i++; return info }
    while (i < n) {
      skipWs()
      if (text[i] !== '"') break
      const key = readString()
      skipWs()
      if (text[i] === ':') i++
      skipWs()
      if (key.value === 'Version') {
        info.versionLine = key.line
        skipValue()
      } else if (key.value === 'Statement') {
        info.statementLine = key.line
        readStatementValue(info)
      } else if (key.value === 'PolicyDocument' || key.value === 'policyDocument') {
        info = readPolicyObject()
      } else {
        skipValue()
      }
      skipWs()
      if (text[i] === ',') { i++; continue }
      if (text[i] === '}') { i++; break }
      break
    }
    return info
  }

  skipWs()
  if (text[i] === '{') {
    policyLines.push(readPolicyObject())
  } else if (text[i] === '[') {
    i++
    skipWs()
    if (text[i] !== ']') {
      while (i < n) {
        policyLines.push(readPolicyObject())
        skipWs()
        if (text[i] === ',') { i++; continue }
        if (text[i] === ']') { i++; break }
        break
      }
    }
  }

  return policyLines
}

function normalizePolicies(parsed) {
  if (Array.isArray(parsed)) {
    if (!parsed.length) throw Error('Policy array must not be empty.')
    return parsed.map(item => {
      if (isPlainObject(item) && (isPlainObject(item.PolicyDocument) || isPlainObject(item.policyDocument))) {
        return item.PolicyDocument ?? item.policyDocument
      }
      return item
    })
  }
  if (isPlainObject(parsed)) {
    if (isPlainObject(parsed.PolicyDocument) || isPlainObject(parsed.policyDocument)) {
      return [parsed.PolicyDocument ?? parsed.policyDocument]
    }
    if (!Object.hasOwn(parsed, 'Statement') && !Object.hasOwn(parsed, 'Version')) {
      throw Error('Input JSON does not look like an IAM policy document.')
    }
    return [parsed]
  }
  throw Error('Expected a JSON IAM policy object or array of policy objects.')
}

function extractPrincipalInfo(principal) {
  if (principal === '*') {
    return { valid: true, isPublic: true, hasServicePrincipal: false }
  }
  if (!isPlainObject(principal)) {
    return { valid: false, isPublic: false, hasServicePrincipal: false }
  }
  const entries = Object.entries(principal)
  if (!entries.length) {
    return { valid: false, isPublic: false, hasServicePrincipal: false }
  }
  let isPublic = false
  let hasServicePrincipal = false
  for (const [key, val] of entries) {
    const vals = toStringArray(val)
    if (!vals || !vals.length) {
      return { valid: false, isPublic: false, hasServicePrincipal: false }
    }
    if (key === 'Service') {
      hasServicePrincipal = true
    }
    for (const v of vals) {
      const trimmed = v.trim()
      if (!trimmed) return { valid: false, isPublic: false, hasServicePrincipal: false }
      if (trimmed === '*' || /^arn:[^:]*:iam::\*:root$/i.test(trimmed)) {
        isPublic = true
      }
    }
  }
  return { valid: true, isPublic, hasServicePrincipal }
}

function inspectCondition(condition) {
  if (condition === undefined) {
    return {
      present: false,
      valid: true,
      hasRestrictingPrincipalKey: false,
      hasConfusedDeputyGuard: false,
      hasPassedToService: false,
      allowsInsecureTransport: false,
      hasWeakWildcard: false,
      hasSecret: false
    }
  }
  if (!isPlainObject(condition)) {
    return {
      present: true,
      valid: false,
      hasRestrictingPrincipalKey: false,
      hasConfusedDeputyGuard: false,
      hasPassedToService: false,
      allowsInsecureTransport: false,
      hasWeakWildcard: false,
      hasSecret: false
    }
  }

  let hasRestrictingPrincipalKey = false
  let hasConfusedDeputyGuard = false
  let hasPassedToService = false
  let allowsInsecureTransport = false
  let hasWeakWildcard = false
  let hasSecret = false

  for (const [rawOp, opBody] of Object.entries(condition)) {
    if (!isPlainObject(opBody)) {
      return {
        present: true,
        valid: false,
        hasRestrictingPrincipalKey,
        hasConfusedDeputyGuard,
        hasPassedToService,
        allowsInsecureTransport,
        hasWeakWildcard,
        hasSecret
      }
    }
    const op = rawOp.trim().toLowerCase()
    const isBoolOp = op === 'bool' || op === 'boolifexists'
    const isLikeOp = wildcardConditionOperators.has(op)

    for (const [rawKey, rawVal] of Object.entries(opBody)) {
      if (hasSecretInText(rawKey) || scanJsonValueForSecrets(rawVal)) {
        hasSecret = true
      }
      const key = rawKey.trim().toLowerCase()
      const values = Array.isArray(rawVal) ? rawVal : [rawVal]
      const strValues = values.map(v => typeof v === 'boolean' ? String(v) : (typeof v === 'string' ? v : ''))

      const allUnrestrictedWildcard = strValues.length > 0 && strValues.every(v => v.trim() === '*' || v.trim() === '*/*')

      if (restrictingPrincipalConditionKeys.has(key) && !allUnrestrictedWildcard) {
        hasRestrictingPrincipalKey = true
      }
      if (confusedDeputyConditionKeys.has(key) && !allUnrestrictedWildcard) {
        hasConfusedDeputyGuard = true
      }
      if (key === 'iam:passedtoservice' && !allUnrestrictedWildcard) {
        hasPassedToService = true
      }
      if (isBoolOp && key === 'aws:securetransport') {
        if (values.some(v => v === false || (typeof v === 'string' && v.trim().toLowerCase() === 'false'))) {
          allowsInsecureTransport = true
        }
      }
      if (isLikeOp && strValues.some(v => {
        const t = v.trim()
        return t === '*' || t === '*/*' || /^arn:[^:]*:\*:\*:\*:/.test(t)
      })) {
        hasWeakWildcard = true
      }
    }
  }

  return {
    present: true,
    valid: true,
    hasRestrictingPrincipalKey,
    hasConfusedDeputyGuard,
    hasPassedToService,
    allowsInsecureTransport,
    hasWeakWildcard,
    hasSecret
  }
}

export function checkIam({ policy }) {
  if (typeof policy !== 'string' || !policy.trim()) {
    throw Error('Supply nonempty IAM policy JSON text.')
  }
  if (bytes(policy) > maxBytes || invalidChars.test(policy)) {
    throw Error('IAM policy input exceeds 512 KiB or contains invalid UTF-8 characters.')
  }
  const normalizedText = policy.startsWith('\uFEFF') ? policy.slice(1) : policy
  const lines = normalizedText.split(/\r\n|\r|\n/)
  if (lines.length > maxLines) {
    throw Error('IAM policy input exceeds 20,000 lines.')
  }

  const parsed = JSON.parse(normalizedText)
  const policies = normalizePolicies(parsed)
  const lineMap = locateJsonLines(normalizedText)

  const counts = {
    linesChecked: lines.length,
    policiesChecked: policies.length,
    statementsChecked: 0,
    valid: 0,
    invalid: 0,
    warnings: 0,
    wildcardAdmin: 0,
    privilegeEscalation: 0,
    publicExposure: 0,
    weakCondition: 0,
    secretExposed: 0,
    policyHygiene: 0
  }

  const errorEvents = []
  const warningEvents = []
  const addEvent = (kind, line, policyIndex, statementIndex, flags) => {
    const uniqueFlags = [...new Set(flags)]
    if (!uniqueFlags.length) return
    const event = {
      kind,
      line,
      policyIndex,
      ...(statementIndex !== undefined ? { statementIndex } : {}),
      flags: uniqueFlags
    }
    if (kind === 'error') {
      counts.invalid++
      errorEvents.push(event)
    } else {
      counts.warnings++
      warningEvents.push(event)
    }
  }

  for (let pIdx = 0; pIdx < policies.length; pIdx++) {
    const doc = policies[pIdx]
    const policyIndex = pIdx + 1
    const pLoc = lineMap[pIdx] || { policyLine: 1, versionLine: 1, statementLine: 1, statementLines: [] }

    if (!isPlainObject(doc)) {
      addEvent('error', pLoc.policyLine, policyIndex, undefined, ['invalid_policy'])
      continue
    }

    const policyWarnFlags = []
    if (!Object.hasOwn(doc, 'Version') || typeof doc.Version !== 'string' || !doc.Version.trim()) {
      policyWarnFlags.push('missing_version')
      counts.policyHygiene++
    } else if (doc.Version.trim() !== '2012-10-17') {
      policyWarnFlags.push('deprecated_version')
      counts.policyHygiene++
    }

    if (typeof doc.Id === 'string' && hasSecretInText(doc.Id)) {
      policyWarnFlags.push('secret_exposed')
      counts.secretExposed++
    }

    if (policyWarnFlags.length) {
      addEvent('warning', pLoc.versionLine, policyIndex, undefined, policyWarnFlags)
    }

    if (!Object.hasOwn(doc, 'Statement')) {
      addEvent('error', pLoc.policyLine, policyIndex, undefined, ['missing_statement'])
      continue
    }

    const rawStatements = Array.isArray(doc.Statement) ? doc.Statement : [doc.Statement]
    if (!rawStatements.length) {
      addEvent('error', pLoc.statementLine, policyIndex, undefined, ['missing_statement'])
      continue
    }

    const seenSids = new Set()

    for (let sIdx = 0; sIdx < rawStatements.length; sIdx++) {
      counts.statementsChecked++
      if (counts.statementsChecked > maxStatements) {
        throw Error('IAM policy exceeds 5,000 statements.')
      }

      const stmt = rawStatements[sIdx]
      const statementIndex = sIdx + 1
      const stmtLine = pLoc.statementLines[sIdx] || pLoc.statementLine || pLoc.policyLine

      if (!isPlainObject(stmt)) {
        addEvent('error', stmtLine, policyIndex, statementIndex, ['invalid_statement'])
        continue
      }

      const errFlags = []
      const warnFlags = []

      if (typeof stmt.Sid === 'string' && stmt.Sid.trim()) {
        const sid = stmt.Sid.trim()
        if (seenSids.has(sid)) {
          warnFlags.push('duplicate_sid')
          counts.policyHygiene++
        } else {
          seenSids.add(sid)
        }
        if (hasSecretInText(sid)) {
          warnFlags.push('secret_exposed')
          counts.secretExposed++
        }
      }

      if (!Object.hasOwn(stmt, 'Effect') || typeof stmt.Effect !== 'string' || !stmt.Effect.trim()) {
        errFlags.push('missing_effect')
      } else if (stmt.Effect !== 'Allow' && stmt.Effect !== 'Deny') {
        errFlags.push('invalid_effect')
      }

      const hasAction = Object.hasOwn(stmt, 'Action')
      const hasNotAction = Object.hasOwn(stmt, 'NotAction')
      const actions = hasAction ? toStringArray(stmt.Action) : null
      const notActions = hasNotAction ? toStringArray(stmt.NotAction) : null
      const validActions = actions && actions.length > 0 && actions.every(a => a.trim().length > 0)
      const validNotActions = notActions && notActions.length > 0 && notActions.every(a => a.trim().length > 0)

      if ((!hasAction && !hasNotAction) || (hasAction && !validActions) || (hasNotAction && !validNotActions)) {
        errFlags.push('missing_action')
      }

      const hasPrincipal = Object.hasOwn(stmt, 'Principal')
      const hasNotPrincipal = Object.hasOwn(stmt, 'NotPrincipal')
      let principalInfo = { valid: true, isPublic: false, hasServicePrincipal: false }
      if (hasPrincipal) {
        principalInfo = extractPrincipalInfo(stmt.Principal)
        if (!principalInfo.valid) errFlags.push('invalid_principal')
      }
      let notPrincipalInfo = { valid: true, isPublic: false, hasServicePrincipal: false }
      if (hasNotPrincipal) {
        notPrincipalInfo = extractPrincipalInfo(stmt.NotPrincipal)
        if (!notPrincipalInfo.valid) errFlags.push('invalid_principal')
      }

      const hasResource = Object.hasOwn(stmt, 'Resource')
      const hasNotResource = Object.hasOwn(stmt, 'NotResource')
      const resources = hasResource ? toStringArray(stmt.Resource) : null
      const notResources = hasNotResource ? toStringArray(stmt.NotResource) : null
      const validResources = resources && resources.length > 0 && resources.every(r => r.trim().length > 0)
      const validNotResources = notResources && notResources.length > 0 && notResources.every(r => r.trim().length > 0)

      const isTrustLike = hasPrincipal || hasNotPrincipal
      if ((!hasResource && !hasNotResource && !isTrustLike) ||
          (hasResource && !validResources) ||
          (hasNotResource && !validNotResources)) {
        errFlags.push('missing_resource')
      }

      const cond = inspectCondition(stmt.Condition)
      if (!cond.valid) {
        errFlags.push('invalid_condition')
      }

      if (cond.hasSecret ||
          (actions && actions.some(hasSecretInText)) ||
          (notActions && notActions.some(hasSecretInText)) ||
          (resources && resources.some(hasSecretInText)) ||
          (notResources && notResources.some(hasSecretInText)) ||
          (hasPrincipal && scanJsonValueForSecrets(stmt.Principal))) {
        warnFlags.push('secret_exposed')
        counts.secretExposed++
      }

      if (stmt.Effect === 'Allow') {
        const actionList = validActions ? actions.map(a => a.trim()) : []
        const resourceList = validResources ? resources.map(r => r.trim()) : []

        const hasWildcardAction = actionList.some(isWildcardValue)
        const hasWildcardResource = resourceList.some(isWildcardValue)
        const hasBroadResource = resourceList.some(isBroadWildcardResource)

        if (hasWildcardAction && (hasWildcardResource || isTrustLike)) {
          warnFlags.push('admin_wildcard')
          counts.wildcardAdmin++
        } else if (hasWildcardAction || actionList.some(isServiceWildcardAction)) {
          warnFlags.push('service_wildcard_action')
          counts.wildcardAdmin++
        }

        if (hasNotAction && validNotActions) {
          warnFlags.push('not_action_allow')
          counts.wildcardAdmin++
        }
        if (hasNotResource && validNotResources) {
          warnFlags.push('not_resource_allow')
          counts.wildcardAdmin++
        }
        if (!hasWildcardAction && hasBroadResource) {
          warnFlags.push('broad_wildcard_resource')
          counts.policyHygiene++
        }

        const hasEscalation = actionList.some(a => escalationActionRe.test(a)) ||
          (actionList.some(a => /^sts:assumerole$/i.test(a)) && hasWildcardResource)
        if (hasEscalation) {
          warnFlags.push('privilege_escalation_action')
          counts.privilegeEscalation++
        }

        if (actionList.some(a => /^iam:passrole$/i.test(a) || /^iam:pass\*$/i.test(a)) &&
            (hasBroadResource || !cond.hasPassedToService)) {
          warnFlags.push('broad_passrole')
          counts.privilegeEscalation++
        }

        if (actionList.some(a => secretReadActionRe.test(a)) && hasBroadResource) {
          warnFlags.push('secret_read_wildcard')
          counts.privilegeEscalation++
        }

        if (hasNotPrincipal) {
          warnFlags.push('not_principal_allow')
          counts.publicExposure++
        }
        if (principalInfo.isPublic && !cond.hasRestrictingPrincipalKey) {
          warnFlags.push('public_principal')
          counts.publicExposure++
        }
        if (principalInfo.hasServicePrincipal && !cond.hasConfusedDeputyGuard) {
          warnFlags.push('missing_confused_deputy_guard')
          counts.publicExposure++
        }

        if (cond.allowsInsecureTransport) {
          warnFlags.push('insecure_transport_allowed')
          counts.weakCondition++
        }
        if (cond.hasWeakWildcard) {
          warnFlags.push('weak_condition_wildcard')
          counts.weakCondition++
        }
        if (actionList.some(a => destructiveActionRe.test(a)) && hasBroadResource && !cond.present) {
          warnFlags.push('unconditional_destructive_action')
          counts.weakCondition++
        }
      } else if (stmt.Effect === 'Deny') {
        if (cond.hasWeakWildcard) {
          warnFlags.push('weak_condition_wildcard')
          counts.weakCondition++
        }
      }

      if (errFlags.length) {
        addEvent('error', stmtLine, policyIndex, statementIndex, errFlags)
      }
      if (warnFlags.length) {
        addEvent('warning', stmtLine, policyIndex, statementIndex, warnFlags)
      }
      if (!errFlags.length && !warnFlags.length) {
        counts.valid++
      }
    }
  }

  const allEvents = [...errorEvents, ...warningEvents]
  return {
    counts,
    events: allEvents.slice(0, maxEvents),
    truncated: allEvents.length > maxEvents
  }
}
