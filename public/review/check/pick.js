// Decides which of the files someone dropped are the migrations to check.
// Works on paths alone, so nothing is read until it has been chosen.
//
// Same order of preference as the command line: supabase/migrations, then a
// folder named migrations, then loose .sql files.

/** Folders that are never a project's own migrations. */
export const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', '.vercel', '.wrangler']);

function clean(p) {
  return String(p).replace(/\\/g, '/').replace(/^(\.\/|\/)+/, '');
}

function dirOf(p) {
  const i = p.lastIndexOf('/');
  return i === -1 ? '' : p.slice(0, i);
}

function depth(dir) {
  return dir === '' ? 0 : dir.split('/').length;
}

function rank(dir) {
  if (dir === 'supabase/migrations' || dir.endsWith('/supabase/migrations')) return 0;
  if (dir === 'migrations' || dir.endsWith('/migrations')) return 1;
  return 2;
}

/**
 * @param {string[]} paths  every path that was offered, relative to what was dropped
 * @returns {null | {dir:string, sql:string[], config:string|null, toml:string|null, elsewhere:number}}
 *   `sql` in replay order. `elsewhere` counts .sql files in other folders that were left out.
 */
export function pickPaths(paths) {
  const byClean = new Map(paths.map((p) => [clean(p), p]));
  const all = [...byClean.keys()].filter((p) => !p.split('/').some((part) => SKIP_DIRS.has(part)));
  const sql = all.filter((p) => p.toLowerCase().endsWith('.sql'));
  if (sql.length === 0) return null;

  const groups = new Map();
  for (const p of sql) {
    const dir = dirOf(p);
    if (!groups.has(dir)) groups.set(dir, []);
    groups.get(dir).push(p);
  }
  const [dir] = [...groups.keys()].sort((a, b) => rank(a) - rank(b) || depth(a) - depth(b) || a.localeCompare(b));
  const chosen = groups.get(dir).sort((a, b) => {
    const x = a.slice(dir.length), y = b.slice(dir.length);
    return x < y ? -1 : x > y ? 1 : 0; // timestamp-prefixed names, so this is chronological
  });

  // The project root is the folder that holds supabase/, or migrations/.
  const root = dir.replace(/(^|\/)(supabase\/)?migrations$/, '');
  const at = (rel) => {
    const p = root ? `${root}/${rel}` : rel;
    return byClean.has(p) ? byClean.get(p) : null;
  };

  return {
    dir,
    sql: chosen.map((p) => byClean.get(p)),
    config: at('rattlecheck.config.json'),
    toml: at('supabase/config.toml'),
    elsewhere: sql.length - chosen.length,
  };
}

/** The file name shown in findings: the path below the migrations folder. */
export function nameIn(dir, path) {
  const p = clean(path);
  return dir && p.startsWith(`${dir}/`) ? p.slice(dir.length + 1) : p;
}
