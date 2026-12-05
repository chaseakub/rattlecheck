// RC002 and functions that turn signed-out callers away in their own body.
// Synthetic SQL only. Each "stays critical" case is a way a guard can look
// present and not hold.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanSql } from './helpers.js';
import { renderTerminal } from '../src/report/terminal.js';

const TABLES = `
create table public.vaults (id uuid primary key default gen_random_uuid(), name text, owner_id uuid);
alter table public.vaults enable row level security;
create table public.members (user_id uuid, role text, vault_id uuid);
alter table public.members enable row level security;`;

const plpgsql = (name, body, { declare = '', returns = 'uuid', args = 'p_name text' } = {}) => `
create function public.${name}(${args}) returns ${returns} language plpgsql security definer set search_path = '' as $$
${declare ? `declare ${declare}` : ''}
begin
${body}
end $$;`;
const sqlBool = (name, body, args = '') => `
create function public.${name}(${args}) returns boolean language sql stable security definer set search_path = '' as $$ ${body} $$;`;

const sev = async (sql) => {
  const r = await scanSql(TABLES + sql);
  const f = r.findings.find((x) => x.rule === 'RC002');
  return { severity: f?.severity, detail: f?.detail, report: r };
};
const INSERT = `insert into public.vaults (name, owner_id) values (p_name, auth.uid()); return null;`;

// ── refuses signed-out callers ───────────────────────────────────────────────

test('guard as the first statement: warning, grade not failed', async () => {
  const { severity, detail, report } = await sev(plpgsql('create_vault', `if auth.uid() is null then raise exception 'not authenticated'; end if; ${INSERT}`));
  assert.equal(severity, 'warning');
  assert.equal(detail, 'refuses signed-out callers');
  assert.equal(report.grade.letter, 'B');
  const out = renderTerminal(report, { technical: true });
  assert.match(out, /first line turns them away/);
  assert.match(out, /revoke execute on function public\.create_vault\(text\) from public, anon;/);
});

test('guard through a variable set in the first statement', async () => {
  const { severity } = await sev(plpgsql('create_vault', `v_user := auth.uid(); if v_user is null then raise exception 'Authentication required'; end if; ${INSERT}`, { declare: 'v_user uuid;' }));
  assert.equal(severity, 'warning');
});

test('guard through a variable set in DECLARE', async () => {
  const { severity } = await sev(plpgsql('create_vault', `IF v_user IS NULL THEN RAISE EXCEPTION 'no'; END IF; ${INSERT}`, { declare: 'v_user uuid := auth.uid();' }));
  assert.equal(severity, 'warning');
});

test('comments around the guard do not hide it', async () => {
  const { severity } = await sev(plpgsql('create_vault', `-- who is calling?\n  if auth.uid() is null then /* stop */ raise exception 'x'; end if; ${INSERT}`));
  assert.equal(severity, 'warning');
});

for (const [why, body, opts] of [
  ['work happens before the guard', `${INSERT.replace(' return null;', '')} if auth.uid() is null then raise exception 'x'; end if; return null;`],
  ['the guard sits inside another IF', `if p_name <> 'skip' then if auth.uid() is null then raise exception 'x'; end if; end if; ${INSERT}`],
  ['the guard only raises a notice', `if auth.uid() is null then raise notice 'x'; end if; ${INSERT}`],
  ['the guard returns instead of raising', `if auth.uid() is null then return null; end if; ${INSERT}`],
  ['the test is inverted', `if auth.uid() is not null then raise exception 'x'; end if; ${INSERT}`],
  ['an exception handler can swallow the guard', `if auth.uid() is null then raise exception 'x'; end if; ${INSERT} exception when others then ${INSERT}`],
  ['the guard is only in a comment', `-- if auth.uid() is null then raise exception 'x'; end if;\n ${INSERT}`],
  ['a helper is trusted by name', `if not public.is_admin() then raise exception 'x'; end if; ${INSERT}`],
  ['the variable is not the one checked', `v_user := auth.uid(); if v_other is null then raise exception 'x'; end if; ${INSERT}`, { declare: 'v_user uuid; v_other uuid;' }],
  ['no guard at all', INSERT],
]) {
  test(`stays critical: ${why}`, async () => {
    const { severity } = await sev(plpgsql('create_vault', body, opts));
    assert.equal(severity, 'critical');
  });
}

// ── answers only about the caller ────────────────────────────────────────────

test('boolean helper filtered on auth.uid(): warning', async () => {
  const { severity, detail } = await sev(sqlBool('has_role', `select exists (select 1 from public.members where user_id = auth.uid() and role = role_name)`, 'role_name text'));
  assert.equal(severity, 'warning');
  assert.equal(detail, 'answers only about the caller');
});

test('boolean helper written in plpgsql with RETURN', async () => {
  const { severity } = await sev(plpgsql('is_member', `return exists (select 1 from public.members m where m.vault_id = p_vault and auth.uid() = m.user_id);`, { returns: 'boolean', args: 'p_vault uuid' }));
  assert.equal(severity, 'warning');
});

for (const [why, body, args] of [
  ['it asks about a user the caller names', `select exists (select 1 from public.members where user_id = p_user)`, 'p_user uuid'],
  ['an OR widens the filter', `select exists (select 1 from public.members where user_id = auth.uid() or role = 'guest')`, ''],
  ['the filter is negated', `select not exists (select 1 from public.members where user_id = auth.uid())`, ''],
  ['auth.uid() is compared with <>', `select exists (select 1 from public.members where user_id <> auth.uid())`, ''],
  ['auth.uid() appears outside the WHERE', `select exists (select auth.uid() = user_id from public.members where role = 'admin')`, ''],
  ['a second statement follows', `delete from public.members; select exists (select 1 from public.members where user_id = auth.uid())`, ''],
  ['a UNION adds rows', `select exists (select 1 from public.members where user_id = auth.uid() union select 1)`, ''],
]) {
  test(`stays critical: boolean helper where ${why}`, async () => {
    const { severity } = await sev(sqlBool('check_it', body, args));
    assert.equal(severity, 'critical');
  });
}

test('a non-boolean function with the same body stays critical', async () => {
  const { severity } = await sev(`
create function public.my_rows() returns setof public.members language sql security definer set search_path = '' as $$
  select * from public.members where user_id = auth.uid() $$;`);
  assert.equal(severity, 'critical');
});

test('an unguarded function beside a guarded one still fails the grade', async () => {
  const r = await scanSql(TABLES
    + plpgsql('create_vault', `if auth.uid() is null then raise exception 'x'; end if; ${INSERT}`)
    + plpgsql('wipe_vaults', `delete from public.vaults; return null;`));
  assert.deepEqual(r.findings.filter((f) => f.rule === 'RC002').map((f) => `${f.name} ${f.severity}`), [
    'public.wipe_vaults(text) critical',
    'public.create_vault(text) warning',
  ]);
  assert.equal(r.grade.letter, 'F');
});
