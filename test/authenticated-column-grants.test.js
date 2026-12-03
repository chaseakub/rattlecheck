import assert from 'node:assert/strict';
import test from 'node:test';
import { parseConfig } from '../src/config.js';
import { scanSql } from './helpers.js';

const config = { defaults: 'clean', authenticatedPrivateColumns: { 'public.profiles': ['email'] } };
const schema = [
  'create table public.profiles (id integer, display_name text, email text, listed boolean);',
  'alter table public.profiles enable row level security;',
].join('\n');
const policy = 'create policy directory on public.profiles for select to authenticated using (listed);';
const baseline = schema + '\n' + policy;
const wide = 'grant select on public.profiles to authenticated;';
const named = 'grant select (id, display_name) on public.profiles to authenticated;';
const permissionFindings = report => report.findings.filter(f => f.rule === 'RC007');

test('RC007 locates the signed-in grant and clears after it is replaced', async () => {
  const project = {
    '01_directory.sql': baseline,
    '02_grants.sql': 'grant select (id, display_name) on public.profiles to anon;\n' + wide,
  };
  const [finding] = permissionFindings(await scanSql(project, { config }));
  assert.equal(finding.name, 'public.profiles.email');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.file, 'supabase/migrations/02_grants.sql');
  assert.equal(finding.line, 2);
  assert.match(finding.message, /authenticated role has table-wide SELECT/);
  assert.match(finding.plain, /any row visible to them/);

  project['03_fix.sql'] = named;
  assert.equal(permissionFindings(await scanSql(project, { config })).length, 1);
  project['03_fix.sql'] = 'revoke select on public.profiles from authenticated;\n' + named;
  assert.deepEqual(permissionFindings(await scanSql(project, { config })), []);
});

test('RC007 follows PUBLIC column grants, SELECT-capable policies and schema USAGE', async () => {
  const signedIn = baseline.replace('select to authenticated', 'all to public');
  const sql = signedIn + '\ngrant select (email) on public.profiles to public;\nrevoke select on public.profiles from authenticated;';
  const [inherited] = permissionFindings(await scanSql(sql, { config }));
  assert.match(inherited.message, /column-level SELECT/);
  assert.equal(inherited.line, 4);

  for (const statement of [
    schema,
    baseline.replace('to authenticated', 'to anon'),
    baseline.replace('for select', 'for delete'),
    baseline.replace('using (listed)', 'using (false)'),
    baseline.replace('for select', 'as restrictive for select'),
    baseline + 'create policy deny on public.profiles as restrictive for all to public using (false);',
    baseline + 'revoke usage on schema public from public, authenticated;',
  ]) {
    assert.deepEqual(permissionFindings(await scanSql(statement + '\n' + wide, { config })), [], statement);
  }
  assert.deepEqual(permissionFindings(await scanSql(sql, { config: { ...config, exposedSchemas: ['api'] } })), []);
});

test('RC007 requires a declared column and preserves separate exceptions for each role', async () => {
  const sql = baseline.replace('to authenticated', 'to public') + '\ngrant select (email) on public.profiles to public;';
  const anonymous = { defaults: 'clean', privateColumns: { 'public.profiles': ['email'] } };
  assert.deepEqual((await scanSql(sql, { config: anonymous })).findings.map(f => f.rule), ['RC006']);
  const both = { ...anonymous, ...config };
  const report = await scanSql(sql, { config: both });
  assert.deepEqual(report.findings.map(f => f.rule), ['RC006', 'RC007']);
  for (const rule of ['RC006', 'RC007']) {
    const allow = [{ rule, object: 'public.profiles.email', reason: 'Intentional contact email for the selected role.' }];
    const reviewed = await scanSql(sql, { config: { ...both, allow } });
    assert.deepEqual(reviewed.allowed.map(f => f.rule), [rule]);
    assert.deepEqual(reviewed.findings.map(f => f.rule), [rule === 'RC006' ? 'RC007' : 'RC006']);
  }
});

test('RC007 uses the final declared columns and the DDL that introduces a covered field', async () => {
  const start = baseline.replace('email text, ', '') + '\n' + wide;
  assert.deepEqual(permissionFindings(await scanSql(start, { config })), []);
  const files = { '01_schema.sql': start, '02_email.sql': 'alter table public.profiles add column email text;' };
  const [added] = permissionFindings(await scanSql(files, { config }));
  assert.equal(added.file, 'supabase/migrations/02_email.sql');
  assert.equal(added.line, 1);
  files['03_remove.sql'] = 'alter table public.profiles drop column email;';
  assert.deepEqual(permissionFindings(await scanSql(files, { config })), []);
});

test('authenticatedPrivateColumns validates table names and field lists', () => {
  assert.deepEqual(parseConfig(JSON.stringify(config)).authenticatedPrivateColumns, config.authenticatedPrivateColumns);
  for (const invalid of [null, [], 'public.profiles', { profiles: ['email'] }, { 'public.profiles': 'email' }, { 'public.profiles': [''] }]) {
    assert.throws(() => parseConfig(JSON.stringify({ authenticatedPrivateColumns: invalid })), /authenticatedPrivateColumns/);
  }
});
