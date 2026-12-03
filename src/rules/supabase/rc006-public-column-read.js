import { readColumnLocation, tableExposure, tableSelectScope } from '../../model.js';
import { alwaysTrue } from './rc005-permissive-true-policy.js';
import { qualified, quoteIdent } from '../../sql/ident.js';

function stripOuterParens(raw) {
  let s = raw.trim();
  while (s.startsWith('(') && s.endsWith(')')) {
    let depth = 0;
    let inSingle = false;
    let inDouble = false;
    let wrapsWhole = true;
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (inSingle) { if (ch === "'" && s[i + 1] !== "'") inSingle = false; else if (ch === "'") i++; continue; }
      if (inDouble) { if (ch === '"' && s[i + 1] !== '"') inDouble = false; else if (ch === '"') i++; continue; }
      if (ch === "'") { inSingle = true; continue; }
      if (ch === '"') { inDouble = true; continue; }
      if (ch === '(') depth++;
      else if (ch === ')') {
        depth--;
        if (depth === 0 && i < s.length - 1) { wrapsWhole = false; break; }
      }
    }
    if (!wrapsWhole || depth !== 0) break;
    s = s.slice(1, -1).trim();
  }
  return s;
}

// Split a SQL boolean expression into top-level AND conjuncts.
// Returns null if a top-level OR is present (never assume a disjunction denies anon).
function topLevelAndConjuncts(raw) {
  const s = stripOuterParens(raw);
  const parts = [];
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let start = 0;
  const isWord = (c) => /[A-Za-z0-9_$]/.test(c ?? '');
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (inSingle) { if (ch === "'" && s[i + 1] !== "'") inSingle = false; else if (ch === "'") i++; continue; }
    if (inDouble) { if (ch === '"' && s[i + 1] !== '"') inDouble = false; else if (ch === '"') i++; continue; }
    if (ch === "'") { inSingle = true; continue; }
    if (ch === '"') { inDouble = true; continue; }
    if (ch === '(') { depth++; continue; }
    if (ch === ')') { depth--; continue; }
    if (depth !== 0) continue;
    const tail = s.slice(i);
    if (!isWord(s[i - 1]) && /^or(?![A-Za-z0-9_$])/i.test(tail)) return null;
    if (!isWord(s[i - 1]) && /^and(?![A-Za-z0-9_$])/i.test(tail)) {
      parts.push(s.slice(start, i).trim());
      i += 2;
      start = i + 1;
    }
  }
  parts.push(s.slice(start).trim());
  return parts;
}

// A single conjunct that is guaranteed false/unknown for the Supabase anon role:
// literal denials, `auth.uid() = <expr>` (since auth.uid() is NULL for anon and
// SQL `=` with NULL is never true), or `auth.role() = 'authenticated'`.
function conjunctDeniesAnon(raw) {
  const s = stripOuterParens(raw);
  const compact = s.toLowerCase().replace(/[\s()]/g, '');
  if (['false', 'false::boolean', "'f'::boolean", 'null', 'null::boolean', '1=0'].includes(compact)) return true;

  // Normalize quoted identifiers on auth.uid() / auth.role() and optional ::type casts.
  const norm = s
    .replace(/"auth"\s*\.\s*"uid"\s*\(\s*\)/gi, 'auth.uid()')
    .replace(/"auth"\s*\.\s*"role"\s*\(\s*\)/gi, 'auth.role()')
    .replace(/\bauth\s*\.\s*uid\s*\(\s*\)/gi, 'auth.uid()')
    .replace(/\bauth\s*\.\s*role\s*\(\s*\)/gi, 'auth.role()');

  if (/^auth\.role\(\)\s*=\s*'authenticated'(?:::[a-z_][a-z0-9_ ]*)?$/i.test(norm) ||
      /^'authenticated'(?:::[a-z_][a-z0-9_ ]*)?\s*=\s*auth\.role\(\)$/i.test(norm)) {
    return true;
  }

  // Strict `=` comparison with auth.uid() against a column/identifier (never IS NOT DISTINCT FROM).
  const ident = String.raw`(?:"[^"]+"|[a-z_][a-z0-9_$]*)(?:\s*\.\s*(?:"[^"]+"|[a-z_][a-z0-9_$]*))*(?:\s*::\s*[a-z_][a-z0-9_ ]*)?`;
  const eqUid = new RegExp(`^(?:auth\\.uid\\(\\)(?:\\s*::\\s*[a-z_][a-z0-9_ ]*)?\\s*=\\s*${ident}|${ident}\\s*=\\s*auth\\.uid\\(\\)(?:\\s*::\\s*[a-z_][a-z0-9_ ]*)?)$`, 'i');
  return eqUid.test(norm);
}

// Policies that cannot return any row to the anon role.
function deniesAnonRows(policy) {
  if (!policy.using) return false;
  const conjuncts = topLevelAndConjuncts(policy.using);
  if (!conjuncts) return false;
  return conjuncts.some(conjunctDeniesAnon);
}

function columnSeverity(name, designated) {
  if (designated.has(name)) return 'high';
  const snake = name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
  if (/^(?:private|internal)_.+/.test(snake) ||
      /^(?:password|password_hash|encrypted_password|api_key|secret_key|private_key|access_token|refresh_token|session_token|ssn|social_security_number)$/.test(snake)) return 'high';
  if (snake === 'email' || snake === 'email_address') return 'warning';
  return null;
}

export default {
  id: 'RC006',
  target: 'supabase',
  severity: 'high',
  title: 'Anonymous SELECT includes a potentially private column',
  summary: 'A row policy can allow public browsing while the SELECT grant also includes private fields on those rows.',
  standards: { cwe: ['CWE-200'], nist80053: ['AC-3', 'AC-6'], cis: ['3.3'] },

  check(model, config = {}) {
    const checked = [];
    const findings = [];
    for (const table of model.tables.values()) {
      if (!table.rls || !tableExposure(model, table).anon) continue;
      const scope = tableSelectScope(table, 'anon');
      if (!scope.all && !scope.columns.size) continue;
      const policies = [...table.policies.values()].filter(p =>
        ['SELECT', 'ALL'].includes(p.cmd) && (p.roles.includes('anon') || p.roles.includes('public')));
      if (!policies.some(p => p.permissive && !deniesAnonRows(p)) || policies.some(p => !p.permissive && deniesAnonRows(p))) continue;

      checked.push(`table:${table.key}`);
      const ref = qualified(table.schema, table.name);
      const names = scope.all ? new Set([...table.columns, ...scope.columns]) : scope.columns;
      const designated = new Set(config.privateColumns?.[table.key] ?? []);
      for (const name of [...names].sort()) {
        const severity = columnSeverity(name, designated);
        if (!severity) continue;
        const field = `${ref}.${quoteIdent(name)}`;
        const grant = scope.all ? 'table-wide SELECT' : 'column-level SELECT';
        findings.push({
          object: `table:${table.key}`, name: field, detail: name, ...readColumnLocation(table, name), severity,
          message: `The anon role has ${grant} on ${ref}. It includes ${quoteIdent(name)} for rows visible under its SELECT policies.`,
          plain: `Signed-out visitors have permission to read ${field} on any row visible to them.`,
          todo: designated.has(name)
            ? 'This column is marked private in your config. Limit anonymous SELECT to the public columns.'
            : 'Review whether this field belongs in the public response. If it is private, grant SELECT only on the public columns.',
          fix: '-- Review grants to anon and PUBLIC, including inherited access.\n-- Revoke the broad SELECT and grant SELECT only on the columns approved for public browsing.',
        });
      }

      // A field-specific exception cannot approve the entire table or its future columns.
      const publicRows = policies.some(p => p.permissive && (p.using == null || alwaysTrue(p.using)));
      if (scope.all && publicRows) {
        findings.push({
          object: `table:${table.key}`, name: table.key, ...readColumnLocation(table, null), severity: 'warning',
          message: `Anonymous table-wide SELECT on ${ref} covers every current and future column on visible rows.`,
          plain: `Adding a column to ${ref} also makes it readable on public rows. The anonymous SELECT grant covers the whole table.`,
          todo: 'Grant SELECT on named public columns, or allow this rule for the table if all current and future columns are intended to be public.',
          fix: '-- Review which columns should be public before replacing the table-wide grant with a named column grant.',
        });
      }
    }
    return { checked, findings };
  },
};
