// SPDX-License-Identifier: MIT
// Local SQL migration & DDL hygiene/safety checker. Parses exported SQL
// scripts in memory and returns redacted counts, 1-based line numbers,
// statement indices, and enum flags without echoing table names, column
// names, identifiers, queries, literals, URLs, or secrets.
const bytes = s => new TextEncoder().encode(s).length
const invalidChars = /[\0\uFFFD\uD800-\uDFFF]/u
const maxBytes = 524288
const maxLines = 20000
const maxStatements = 5000
const maxEvents = 50

const providerKeyRe = /\b(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,})\b/
const credUriRe = /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/([^\s/:@]{1,64}):([^\s/@]{1,128})@[^\s/]+/gi
const pemKeyRe = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/
const placeholderRe = /^(?:changeme|change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]*|placeholder|example|todo|tbd|fixme|redacted|\[redacted\]|\*{3,}|x{4,}|<[^>]{1,64}>|\$\{[^}]{1,128}\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]{1,64}\}\}?|\?|:?[a-z_][a-z0-9_]*_placeholder)$/i

const validLeadVerbs = new Set([
  'SELECT', 'WITH', 'INSERT', 'UPDATE', 'DELETE', 'MERGE', 'REPLACE',
  'CREATE', 'ALTER', 'DROP', 'TRUNCATE', 'GRANT', 'REVOKE',
  'BEGIN', 'START', 'COMMIT', 'END', 'ROLLBACK', 'SAVEPOINT', 'RELEASE',
  'SET', 'RESET', 'PRAGMA', 'USE', 'SHOW', 'EXPLAIN', 'ANALYZE', 'ANALYSE',
  'VACUUM', 'REINDEX', 'LOCK', 'UNLOCK', 'COMMENT', 'COPY', 'CALL', 'DO',
  'EXEC', 'EXECUTE', 'DECLARE', 'PREPARE', 'DEALLOCATE', 'FLUSH',
  'RENAME', 'ATTACH', 'DETACH', 'CLUSTER', 'REFRESH', 'LOAD', 'IMPORT'
])

const nonColumnDropTargets = new Set([
  'CONSTRAINT', 'INDEX', 'KEY', 'PRIMARY', 'FOREIGN', 'UNIQUE',
  'CHECK', 'DEFAULT', 'TRIGGER', 'PARTITION', 'POLICY', 'RULE'
])

const nonColumnAddTargets = new Set([
  'CONSTRAINT', 'INDEX', 'KEY', 'PRIMARY', 'FOREIGN', 'UNIQUE',
  'CHECK', 'PARTITION', 'FULLTEXT', 'SPATIAL'
])

function isPlaceholder(value) {
  const s = String(value || '').trim()
  return !s || placeholderRe.test(s)
}

function hasSecretValue(value) {
  const s = String(value || '').trim()
  if (!s || isPlaceholder(s)) return false
  if (providerKeyRe.test(s) || pemKeyRe.test(s)) return true

  credUriRe.lastIndex = 0
  let m
  while ((m = credUriRe.exec(s)) !== null) {
    if (!isPlaceholder(m[2])) return true
  }

  return false
}

function tokenizeSql(text) {
  const tokens = []
  let line = 1
  let i = 0

  while (i < text.length) {
    const ch = text[i]

    if (ch === '\r') {
      if (text[i + 1] === '\n') i++
      line++
      i++
      continue
    }
    if (ch === '\n') {
      line++
      i++
      continue
    }
    if (ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v') {
      i++
      continue
    }

    // Single-line -- comment
    if (ch === '-' && text[i + 1] === '-') {
      i += 2
      while (i < text.length && text[i] !== '\n' && text[i] !== '\r') i++
      continue
    }

    // Single-line # comment (MySQL style)
    if (ch === '#') {
      i++
      while (i < text.length && text[i] !== '\n' && text[i] !== '\r') i++
      continue
    }

    // Block comment /* ... */
    if (ch === '/' && text[i + 1] === '*') {
      i += 2
      let closed = false
      while (i < text.length) {
        const c = text[i]
        if (c === '*' && text[i + 1] === '/') {
          i += 2
          closed = true
          break
        }
        if (c === '\r') {
          if (text[i + 1] === '\n') i++
          line++
          i++
          continue
        }
        if (c === '\n') line++
        i++
      }
      if (!closed) {
        throw Error('Unclosed block comment in SQL input.')
      }
      continue
    }

    // Postgres dollar-quoted string $tag$...$tag$
    if (ch === '$') {
      const rest = text.slice(i)
      const tagMatch = rest.match(/^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/)
      if (tagMatch) {
        const tag = tagMatch[0]
        const startLine = line
        i += tag.length
        const closeIdx = text.indexOf(tag, i)
        if (closeIdx === -1) {
          throw Error('Unclosed dollar-quoted string in SQL input.')
        }
        const value = text.slice(i, closeIdx)
        for (let k = 0; k < value.length; k++) {
          if (value[k] === '\r') {
            if (value[k + 1] === '\n') k++
            line++
          } else if (value[k] === '\n') {
            line++
          }
        }
        i = closeIdx + tag.length
        tokens.push({ type: 'STR', value, line: startLine })
        continue
      }
    }

    // Single-quoted string literal '...'
    if (ch === "'") {
      const startLine = line
      i++
      let value = ''
      let closed = false
      while (i < text.length) {
        const c = text[i]
        if (c === "'" && text[i + 1] === "'") {
          value += "'"
          i += 2
          continue
        }
        if (c === '\\' && i + 1 < text.length) {
          const next = text[i + 1]
          if (next === '\r') {
            if (text[i + 2] === '\n') i++
            line++
            value += '\n'
            i += 2
            continue
          }
          if (next === '\n') {
            line++
            value += '\n'
            i += 2
            continue
          }
          value += next
          i += 2
          continue
        }
        if (c === "'") {
          closed = true
          i++
          break
        }
        if (c === '\r') {
          if (text[i + 1] === '\n') i++
          line++
          value += '\n'
          i++
          continue
        }
        if (c === '\n') line++
        value += c
        i++
      }
      if (!closed) {
        throw Error('Unclosed string literal in SQL input.')
      }
      tokens.push({ type: 'STR', value, line: startLine })
      continue
    }

    // Quoted identifiers ("..." or `...`)
    if (ch === '"' || ch === '`') {
      const quote = ch
      const startLine = line
      i++
      let value = ''
      let closed = false
      while (i < text.length) {
        const c = text[i]
        if (c === quote && text[i + 1] === quote) {
          value += quote
          i += 2
          continue
        }
        if (c === quote) {
          closed = true
          i++
          break
        }
        if (c === '\r') {
          if (text[i + 1] === '\n') i++
          line++
          value += '\n'
          i++
          continue
        }
        if (c === '\n') line++
        value += c
        i++
      }
      if (!closed) {
        throw Error('Unclosed quoted identifier in SQL input.')
      }
      tokens.push({ type: 'IDENT', value, upper: value.toUpperCase(), line: startLine })
      continue
    }

    if (ch === ';' || ch === '(' || ch === ')' || ch === ',') {
      tokens.push({ type: ch, line })
      i++
      continue
    }

    if (ch === '|' && text[i + 1] === '|') {
      tokens.push({ type: 'OP', value: '||', line })
      i += 2
      continue
    }

    if (ch === '=' || ch === '+' || ch === '*' || ch === '@' || ch === '.' || ch === '<' || ch === '>' || ch === '!') {
      const two = text.slice(i, i + 2)
      if (two === '<>' || two === '!=' || two === '<=' || two === '>=') {
        tokens.push({ type: 'OP', value: two, line })
        i += 2
      } else {
        tokens.push({ type: 'OP', value: ch, line })
        i++
      }
      continue
    }

    if (/[A-Za-z0-9_$]/.test(ch)) {
      const startLine = line
      let value = ''
      while (i < text.length && /[A-Za-z0-9_$]/.test(text[i])) {
        value += text[i]
        i++
      }
      tokens.push({ type: 'WORD', value, upper: value.toUpperCase(), line: startLine })
      continue
    }

    // Other punctuation/operators (e.g. :, -, /, %, &)
    tokens.push({ type: 'OP', value: ch, line })
    i++
  }

  return tokens
}

function splitStatements(tokens) {
  const statements = []
  let current = []
  for (const tok of tokens) {
    if (tok.type === ';') {
      if (current.length) {
        statements.push(current)
        current = []
      }
      continue
    }
    current.push(tok)
  }
  if (current.length) statements.push(current)
  return statements
}

function topLevelWords(tokens) {
  const out = []
  let depth = 0
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]
    if (t.type === '(') depth++
    else if (t.type === ')') depth = Math.max(0, depth - 1)
    else if (depth === 0) out.push({ tok: t, index: i })
  }
  return out
}

function hasBalancedParens(tokens) {
  let depth = 0
  for (const t of tokens) {
    if (t.type === '(') depth++
    else if (t.type === ')') {
      depth--
      if (depth < 0) return false
    }
  }
  return depth === 0
}

function wordAt(tokens, idx) {
  const t = tokens[idx]
  return t && t.type === 'WORD' ? t.upper : ''
}

export function checkSql({ sql } = {}) {
  if (typeof sql !== 'string') {
    throw Error('Supply sql as a nonempty UTF-8 string.')
  }
  const clean = sql.replace(/^\uFEFF/, '')
  if (!clean.trim() || invalidChars.test(clean) || bytes(clean) > maxBytes) {
    throw Error('Supply valid UTF-8 SQL text up to 512 KiB.')
  }

  const linesChecked = clean.trim().split(/\r\n|\r|\n/).length
  if (linesChecked > maxLines) {
    throw Error('SQL input exceeds 20,000 lines.')
  }

  const tokens = tokenizeSql(clean)
  const statements = splitStatements(tokens)
  if (!statements.length) {
    throw Error('SQL input contains no statements.')
  }
  if (statements.length > maxStatements) {
    throw Error('SQL input exceeds 5,000 statements.')
  }

  const counts = {
    linesChecked,
    statementsChecked: statements.length,
    valid: 0,
    invalid: 0,
    warnings: 0,
    destructiveDdl: 0,
    unfilteredDml: 0,
    riskyDdl: 0,
    excessivePrivilege: 0,
    secretExposed: 0,
    dangerousExec: 0,
    unclosedTransaction: 0
  }

  const events = []
  let totalEvents = 0

  function pushEvent(kind, line, flags, statementIndex) {
    totalEvents++
    if (kind === 'warning') counts.warnings++
    if (events.length < maxEvents) {
      events.push({
        kind,
        line,
        ...(statementIndex !== undefined ? { statementIndex } : {}),
        flags
      })
    }
  }

  let txOpen = false
  let txLine = 0

  for (let sIdx = 0; sIdx < statements.length; sIdx++) {
    const stmt = statements[sIdx]
    const statementIndex = sIdx + 1
    const stmtLine = stmt[0].line

    const leadVerb = stmt[0].type === 'WORD' ? stmt[0].upper : (stmt[0].type === '(' ? 'SELECT' : '')
    if (!validLeadVerbs.has(leadVerb)) {
      counts.invalid++
      pushEvent('invalid_entry', stmtLine, ['invalid_syntax'], statementIndex)
      continue
    }

    if (!hasBalancedParens(stmt)) {
      counts.invalid++
      pushEvent('invalid_entry', stmtLine, ['unbalanced_parens'], statementIndex)
      continue
    }

    counts.valid++
    const flags = []
    const top = topLevelWords(stmt)
    const topWords = top.map(x => x.tok)

    // Transaction tracking
    if (leadVerb === 'BEGIN' || (leadVerb === 'START' && wordAt(stmt, 1) === 'TRANSACTION')) {
      const second = wordAt(stmt, 1)
      if (leadVerb === 'START' || !second || second === 'TRANSACTION' || second === 'WORK' || second === 'DEFERRED' || second === 'IMMEDIATE' || second === 'EXCLUSIVE') {
        txOpen = true
        txLine = stmtLine
      }
    } else if (leadVerb === 'COMMIT' || leadVerb === 'END' || (leadVerb === 'ROLLBACK' && !stmt.some(t => t.type === 'WORD' && t.upper === 'SAVEPOINT'))) {
      txOpen = false
    }

    // 1. Destructive DDL
    const ddlFlags = []
    if (leadVerb === 'DROP') {
      const target = wordAt(stmt, 1)
      if (target === 'TABLE') ddlFlags.push('drop_table')
      else if (target === 'DATABASE') ddlFlags.push('drop_database')
      else if (target === 'SCHEMA') ddlFlags.push('drop_schema')
    } else if (leadVerb === 'TRUNCATE') {
      ddlFlags.push('truncate_table')
    } else if (leadVerb === 'ALTER' && wordAt(stmt, 1) === 'TABLE') {
      for (let j = 2; j < topWords.length; j++) {
        if (topWords[j].type === 'WORD' && topWords[j].upper === 'DROP') {
          const nextTok = topWords[j + 1]
          if (nextTok && (nextTok.type === 'WORD' || nextTok.type === 'IDENT')) {
            if (nextTok.type === 'WORD' && nextTok.upper === 'COLUMN') {
              ddlFlags.push('drop_column')
              break
            }
            if (nextTok.type !== 'WORD' || !nonColumnDropTargets.has(nextTok.upper)) {
              ddlFlags.push('drop_column')
              break
            }
          }
        }
      }
    }
    if (ddlFlags.length) {
      counts.destructiveDdl++
      flags.push(...ddlFlags)
    }

    // 2. Unfiltered DML (DELETE / UPDATE without top-level WHERE)
    const dmlFlags = []
    if (leadVerb === 'DELETE') {
      const hasWhere = topWords.some(t => t.type === 'WORD' && t.upper === 'WHERE')
      if (!hasWhere) dmlFlags.push('delete_without_where')
    } else if (leadVerb === 'UPDATE') {
      const hasWhere = topWords.some(t => t.type === 'WORD' && t.upper === 'WHERE')
      if (!hasWhere) dmlFlags.push('update_without_where')
    } else if (leadVerb === 'WITH') {
      for (let j = 0; j < topWords.length; j++) {
        if (topWords[j].type === 'WORD' && (topWords[j].upper === 'DELETE' || topWords[j].upper === 'UPDATE')) {
          const tail = topWords.slice(j + 1)
          if (!tail.some(t => t.type === 'WORD' && t.upper === 'WHERE')) {
            dmlFlags.push(topWords[j].upper === 'DELETE' ? 'delete_without_where' : 'update_without_where')
          }
          break
        }
      }
    }
    if (dmlFlags.length) {
      counts.unfilteredDml++
      flags.push(...dmlFlags)
    }

    // 3. Risky DDL & disabled integrity checks
    const riskyFlags = []
    if (leadVerb === 'ALTER' && wordAt(stmt, 1) === 'TABLE') {
      for (let j = 2; j < topWords.length; j++) {
        if (topWords[j].type === 'WORD' && topWords[j].upper === 'ADD') {
          const target = topWords[j + 1]
          if (target && target.type === 'WORD' && nonColumnAddTargets.has(target.upper)) continue
          // Scan clause until next comma at top level or end
          let end = j + 1
          while (end < topWords.length && topWords[end].type !== ',') end++
          const clause = topWords.slice(j + 1, end)
          let hasNotNull = false
          let hasDefault = false
          for (let k = 0; k < clause.length; k++) {
            if (clause[k].type === 'WORD' && clause[k].upper === 'NOT' &&
                clause[k + 1]?.type === 'WORD' && clause[k + 1].upper === 'NULL') {
              hasNotNull = true
            }
            if (clause[k].type === 'WORD' && clause[k].upper === 'DEFAULT') {
              hasDefault = true
            }
          }
          if (hasNotNull && !hasDefault) {
            riskyFlags.push('alter_add_not_null_no_default')
            break
          }
        }
        if (topWords[j].type === 'WORD' && topWords[j].upper === 'DISABLE' &&
            topWords[j + 1]?.type === 'WORD' && topWords[j + 1].upper === 'TRIGGER') {
          riskyFlags.push('disabled_integrity_check')
        }
      }
    } else if (leadVerb === 'LOCK' && (wordAt(stmt, 1) === 'TABLE' || wordAt(stmt, 1) === 'TABLES')) {
      riskyFlags.push('explicit_table_lock')
    } else if (leadVerb === 'SET' || leadVerb === 'PRAGMA') {
      let idx = 1
      if (leadVerb === 'SET' && ['GLOBAL', 'SESSION', 'LOCAL', 'PERSIST'].includes(wordAt(stmt, idx))) idx++
      const rawSetting = stmt[idx]?.type === 'WORD' ? stmt[idx].upper : ''
      const settingName = rawSetting.replace(/^@@(?:GLOBAL\.|SESSION\.)?/, '')
      let valIdx = idx + 1
      if (stmt[valIdx]?.type === 'OP' && stmt[valIdx].value === '=') valIdx++
      else if (stmt[valIdx]?.type === 'WORD' && stmt[valIdx].upper === 'TO') valIdx++
      const valTok = stmt[valIdx]
      const valUpper = valTok ? (valTok.type === 'WORD' ? valTok.upper : (valTok.type === 'STR' ? valTok.value.toUpperCase() : '')) : ''
      if ((settingName === 'FOREIGN_KEY_CHECKS' || settingName === 'FOREIGN_KEYS') &&
          (valUpper === '0' || valUpper === 'OFF' || valUpper === 'FALSE')) {
        riskyFlags.push('disabled_integrity_check')
      } else if (settingName === 'SESSION_REPLICATION_ROLE' && valUpper === 'REPLICA') {
        riskyFlags.push('disabled_integrity_check')
      }
    }
    if (riskyFlags.length) {
      counts.riskyDdl++
      flags.push(...new Set(riskyFlags))
    }

    // 4. Excessive privileges
    const privFlags = []
    if (leadVerb === 'GRANT') {
      const hasAll = topWords.some((t, idx) =>
        t.type === 'WORD' && t.upper === 'ALL' &&
        (idx === 1 || (topWords[idx - 1].type === 'WORD' && topWords[idx - 1].upper === 'GRANT'))
      )
      if (hasAll) privFlags.push('grant_all')

      for (let j = 0; j < topWords.length; j++) {
        if (topWords[j].type === 'WORD' && topWords[j].upper === 'TO' &&
            topWords[j + 1]?.type === 'WORD' && topWords[j + 1].upper === 'PUBLIC') {
          privFlags.push('grant_to_public')
        }
        if (topWords[j].type === 'WORD' && topWords[j].upper === 'WITH' &&
            topWords[j + 1]?.type === 'WORD' && topWords[j + 1].upper === 'GRANT' &&
            topWords[j + 2]?.type === 'WORD' && topWords[j + 2].upper === 'OPTION') {
          privFlags.push('grant_with_grant_option')
        }
        if (topWords[j].type === 'OP' && topWords[j].value === '@' &&
            topWords[j + 1]?.type === 'STR' && topWords[j + 1].value.trim() === '%') {
          privFlags.push('wildcard_host_grant')
        }
      }
    } else if ((leadVerb === 'CREATE' || leadVerb === 'ALTER') && wordAt(stmt, 1) === 'USER') {
      for (let j = 2; j < topWords.length; j++) {
        if (topWords[j].type === 'OP' && topWords[j].value === '@' &&
            topWords[j + 1]?.type === 'STR' && topWords[j + 1].value.trim() === '%') {
          privFlags.push('wildcard_host_grant')
        }
      }
    }
    if (privFlags.length) {
      counts.excessivePrivilege++
      flags.push(...new Set(privFlags))
    }

    // 5. Embedded secrets / passwords
    const secretFlags = []
    if ((leadVerb === 'CREATE' || leadVerb === 'ALTER') && (wordAt(stmt, 1) === 'USER' || wordAt(stmt, 1) === 'ROLE')) {
      for (let j = 2; j < stmt.length; j++) {
        if (stmt[j].type === 'WORD' && stmt[j].upper === 'IDENTIFIED' &&
            stmt[j + 1]?.type === 'WORD' && stmt[j + 1].upper === 'BY' &&
            stmt[j + 2]?.type === 'STR') {
          if (!isPlaceholder(stmt[j + 2].value)) secretFlags.push('password_in_ddl')
        }
        if (stmt[j].type === 'WORD' && stmt[j].upper === 'PASSWORD' &&
            stmt[j + 1]?.type === 'STR') {
          if (!isPlaceholder(stmt[j + 1].value)) secretFlags.push('password_in_ddl')
        }
      }
    }
    for (const tok of stmt) {
      if ((tok.type === 'STR' || tok.type === 'WORD') && hasSecretValue(tok.value)) {
        secretFlags.push('secret_in_sql')
        break
      }
    }
    if (secretFlags.length) {
      counts.secretExposed++
      flags.push(...new Set(secretFlags))
    }

    // 6. Dangerous OS / file / dynamic SQL execution
    const execFlags = []
    if (leadVerb === 'COPY') {
      for (let j = 1; j < topWords.length; j++) {
        if (topWords[j].type === 'WORD' &&
            (topWords[j].upper === 'FROM' || topWords[j].upper === 'TO') &&
            topWords[j + 1]?.type === 'WORD' && topWords[j + 1].upper === 'PROGRAM') {
          execFlags.push('os_command_exec')
          break
        }
      }
    }
    for (let j = 0; j < stmt.length; j++) {
      const t = stmt[j]
      if (t.type === 'WORD' && t.upper === 'XP_CMDSHELL') {
        execFlags.push('os_command_exec')
      }
      if (t.type === 'WORD' && t.upper === 'INTO' &&
          stmt[j + 1]?.type === 'WORD' && (stmt[j + 1].upper === 'OUTFILE' || stmt[j + 1].upper === 'DUMPFILE')) {
        execFlags.push('file_io_exec')
      }
      if (t.type === 'WORD' && t.upper === 'LOAD_FILE' && stmt[j + 1]?.type === '(') {
        execFlags.push('file_io_exec')
      }
    }
    if (leadVerb === 'EXEC' || leadVerb === 'EXECUTE') {
      const hasConcat = stmt.some(t => t.type === 'OP' && (t.value === '||' || t.value === '+'))
      if (hasConcat) execFlags.push('dynamic_sql_exec')
    }
    if (execFlags.length) {
      counts.dangerousExec++
      flags.push(...new Set(execFlags))
    }

    if (flags.length) {
      pushEvent('warning', stmtLine, flags, statementIndex)
    }
  }

  if (txOpen) {
    counts.unclosedTransaction++
    pushEvent('warning', txLine, ['unclosed_transaction'])
  }

  if (counts.valid === 0 && counts.invalid > 0) {
    throw Error('SQL input contains no valid SQL statements.')
  }

  return {
    counts,
    events,
    truncated: totalEvents > maxEvents
  }
}
