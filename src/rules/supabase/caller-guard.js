// Does a SECURITY DEFINER function's own body keep a signed-out caller out?
//
// Two shapes are recognised, both narrow on purpose. A miss leaves the finding
// critical, which is the safe direction. Anything not listed here is not a
// guard as far as this file is concerned: helper functions trusted by name
// (is_admin(), has_role()), JWT claim checks, checks that come after the
// function has already read or written something.
//
//   refuses-signed-out   plpgsql whose first action is
//                          if auth.uid() is null then raise exception ...
//                        (directly, or through a variable set from auth.uid()).
//
//   answers-about-caller returns boolean, and the whole body is one
//                          exists (select ... where ... = auth.uid() ...)
//                        with no OR anywhere. A signed-out caller gets false; a
//                        signed-in caller learns only something about themself.

const stripComments = (sql) => sql.replace(/--[^\n]*/g, ' ').replace(/\/\*[\s\S]*?\*\//g, ' ');
const flatten = (sql) => stripComments(sql).replace(/\s+/g, ' ').trim().toLowerCase();

function refusesSignedOut(body) {
  const flat = flatten(body);
  const begin = /\bbegin\b/.exec(flat);
  if (!begin) return false;
  const declared = flat.slice(0, begin.index);
  const main = flat.slice(begin.index + begin[0].length);

  // if auth.uid() is null then raise exception
  // A handler could catch the guard's own exception and carry on.
  if (/\bexception\s+when\b/.test(main)) return false;

  // The guard has to be the first statement, not inside another IF or block.
  if (/^\s*if\s*\(?\s*auth\.uid\(\)\s+is\s+null\s*\)?\s*then\s+raise\s+exception\b/.test(main)) return true;

  // v := auth.uid();  if v is null then raise exception
  // The variable may be set in DECLARE or as the first statement after BEGIN.
  const inDeclare = /\b([a-z_][a-z0-9_]*)\s+uuid\s*(?::=|=|default)\s*auth\.uid\(\)\s*;/.exec(declared);
  const inBody = /^\s*([a-z_][a-z0-9_]*)\s*:=\s*auth\.uid\(\)\s*;/.exec(main);
  for (const m of [inDeclare, inBody]) {
    if (!m) continue;
    const rest = m === inBody ? main.slice(m[0].length) : main;
    const viaVar = new RegExp(`^\\s*if\\s*\\(?\\s*${m[1]}\\s+is\\s+null\\s*\\)?\\s*then\\s+raise\\s+exception\\b`).exec(rest);
    if (viaVar) return true;
  }
  return false;
}

function answersAboutCaller(f) {
  if (!f.returnsBoolean) return false;
  let flat = flatten(f.body).replace(/;\s*$/, '');
  // plpgsql wrapper: begin return ( ... ); end
  const wrapped = /^begin\s+return\s+(.*?)\s*;\s*end$/.exec(flat);
  if (wrapped) flat = wrapped[1];
  flat = flat.replace(/^return\s+/, '').replace(/^select\s+/, '');
  while (/^\(.*\)$/.test(flat) && balanced(flat.slice(1, -1))) flat = flat.slice(1, -1).trim();
  if (!/^exists\s*\(\s*select\b/.test(flat)) return false;
  const inner = flat.slice(flat.indexOf('(') + 1, -1);
  if (!flat.endsWith(')') || !balanced(inner)) return false;
  if (/;/.test(flat)) return false;
  if (/\b(or|union|intersect|except|not|insert|update|delete|execute)\b/.test(flat)) return false;
  const where = /\bwhere\b(.*)$/.exec(inner);
  if (!where) return false;
  return /(=\s*auth\.uid\(\)|auth\.uid\(\)\s*=)/.test(where[1]);
}

function balanced(s) {
  let depth = 0;
  for (const ch of s) {
    if (ch === '(') depth++;
    else if (ch === ')' && --depth < 0) return false;
  }
  return depth === 0;
}

/** @returns {null | 'refuses-signed-out' | 'answers-about-caller'} */
export function callerGuard(f) {
  if (!f.body) return null;
  if (refusesSignedOut(f.body)) return 'refuses-signed-out';
  if (answersAboutCaller(f)) return 'answers-about-caller';
  return null;
}

/**
 * Where to look first among functions that stay critical. This only orders the
 * list. It never lowers a severity, so a wrong guess costs reading time, not safety.
 *   1  changes data and never refers to the caller
 *   2  reads data and never refers to the caller
 *   3  refers to the caller somewhere (it may check; this file could not prove it)
 */
export function reviewOrder(f) {
  const flat = flatten(f.body ?? '');
  if (/\bauth\.(uid|jwt|role|email)\s*\(/.test(flat) || /request\.jwt/.test(flat)) return 3;
  return /\b(insert\s+into|update\s+\S+\s+set|delete\s+from|truncate|merge\s+into|drop\s+|alter\s+|execute)\b/.test(flat) ? 1 : 2;
}
