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
// Returns null if a top-level OR is present (never assume a disjunction denies a role).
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

// Only literal denials prove that a policy can never return a row to any role.
function isLiteralDenial(raw) {
  const expression = raw?.toLowerCase().replace(/[\s()]/g, '');
  return ['false', 'false::boolean', "'f'::boolean", 'null', 'null::boolean', '1=0'].includes(expression);
}

// For the Supabase anon role, auth.uid() is NULL (so strict `=` never matches)
// and auth.role() is 'anon' (so `auth.role() = 'authenticated'` never matches).
function conjunctDeniesAnon(raw) {
  const s = stripOuterParens(raw);
  if (isLiteralDenial(s)) return true;

  const norm = s
    .replace(/"auth"\s*\.\s*"uid"\s*\(\s*\)/gi, 'auth.uid()')
    .replace(/"auth"\s*\.\s*"role"\s*\(\s*\)/gi, 'auth.role()')
    .replace(/\bauth\s*\.\s*uid\s*\(\s*\)/gi, 'auth.uid()')
    .replace(/\bauth\s*\.\s*role\s*\(\s*\)/gi, 'auth.role()');

  if (/^auth\.role\(\)\s*=\s*'authenticated'(?:::[a-z_][a-z0-9_ ]*)?$/i.test(norm) ||
      /^'authenticated'(?:::[a-z_][a-z0-9_ ]*)?\s*=\s*auth\.role\(\)$/i.test(norm)) {
    return true;
  }

  const ident = String.raw`(?:"[^"]+"|[a-z_][a-z0-9_$]*)(?:\s*\.\s*(?:"[^"]+"|[a-z_][a-z0-9_$]*))*(?:\s*::\s*[a-z_][a-z0-9_ ]*)?`;
  const eqUid = new RegExp(`^(?:auth\\.uid\\(\\)(?:\\s*::\\s*[a-z_][a-z0-9_ ]*)?\\s*=\\s*${ident}|${ident}\\s*=\\s*auth\\.uid\\(\\)(?:\\s*::\\s*[a-z_][a-z0-9_ ]*)?)$`, 'i');
  return eqUid.test(norm);
}

function deniesRowsForRole(policy, role) {
  if (!policy.using) return false;
  if (isLiteralDenial(policy.using)) return true;
  if (role !== 'anon') return false;
  const conjuncts = topLevelAndConjuncts(policy.using);
  if (!conjuncts) return false;
  return conjuncts.some(conjunctDeniesAnon);
}

// A row must pass at least one permissive policy and every restrictive policy.
export function readableSelectPolicies(table, role) {
  const policies = [...table.policies.values()].filter(policy =>
    ['SELECT', 'ALL'].includes(policy.cmd) && (policy.roles.includes(role) || policy.roles.includes('public')));
  if (!policies.some(p => p.permissive && !deniesRowsForRole(p, role))) return [];
  if (policies.some(p => !p.permissive && deniesRowsForRole(p, role))) return [];
  return policies;
}
