// A deliberately public SECURITY DEFINER function (a store locator, a short-link
// resolver) is a real design. RC002 should still warn about it, and the same
// output should say how to record the decision. Synthetic SQL, owned by this repo.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanSql, ids } from './helpers.js';
import { renderTerminal } from '../src/report/terminal.js';

const SQL = `
create table public.stores (id uuid primary key, name text not null, city text not null, manager_phone text);
alter table public.stores enable row level security;
create table public.orders (id uuid primary key, customer_id uuid not null, total_cents integer not null);
alter table public.orders enable row level security;

-- Deliberate: anyone may look up a store by city. Returns name and city only.
create function public.find_store(p_city text)
returns table (name text, city text)
language sql stable security definer set search_path = ''
as $$ select s.name, s.city from public.stores s where s.city = p_city $$;
revoke all on function public.find_store(text) from public;
grant execute on function public.find_store(text) to anon, authenticated;

-- Not deliberate: default grants left this one open.
create function public.refund_order(p_order uuid)
returns void
language sql security definer set search_path = ''
as $$ delete from public.orders o where o.id = p_order $$;
`;

const INTENDED = 'public.find_store(text)';
const UNEXPECTED = 'public.refund_order(uuid)';
const allowLine = (object) => `{"rule":"RC002","object":"${object}","reason":`;

test('RC002 output says how to record a deliberately public function', async () => {
  const r = await scanSql(SQL);
  assert.deepEqual(ids(r), [`RC002 ${INTENDED}`, `RC002 ${UNEXPECTED}`]);
  assert.deepEqual(r.findings.map((f) => f.severity), ['critical', 'warning']);
  for (const out of [renderTerminal(r), renderTerminal(r, { technical: true })]) {
    assert.match(out, /Meant to be public\?/);
    assert.match(out, /rattlecheck\.config\.json/);
    // The exact object name to paste, signature included, for each function.
    assert.ok(out.includes(allowLine(INTENDED)), 'names the allow entry for find_store');
    assert.ok(out.includes(allowLine(UNEXPECTED)), 'names the allow entry for refund_order');
    assert.match(out, /only data anyone may see/);
  }
});

test('the allow entry shown in the output is accepted by the config loader', async () => {
  const r = await scanSql(SQL);
  const shown = renderTerminal(r).split('\n').find((l) => l.includes(allowLine(INTENDED)));
  const entry = JSON.parse(shown.trim().replace('"reason":"..."', '"reason":"Returns store name and city only. Both are on the public website."'));
  const reviewed = await scanSql(SQL, { config: { allow: [entry] } });
  assert.deepEqual(reviewed.allowed.map((f) => `${f.rule} ${f.name}`), [`RC002 ${INTENDED}`]);
  assert.deepEqual(reviewed.configWarnings, []);
});

test('recording the intended function keeps the warning on the unexpected one', async () => {
  const before = await scanSql(SQL);
  const after = await scanSql(SQL, {
    config: { allow: [{ rule: 'RC002', object: INTENDED, reason: 'Returns store name and city only. Both are on the public website.' }] },
  });
  assert.deepEqual(ids(after), [`RC002 ${UNEXPECTED}`]);
  assert.equal(after.findings[0].severity, 'critical');
  assert.equal(after.grade.letter, before.grade.letter, 'one open critical function still fails the grade');
  const out = renderTerminal(after);
  assert.match(out, /CRITICAL/);
  assert.match(out, /1 finding allowed by rattlecheck\.config\.json/);
  assert.ok(!out.includes(allowLine(INTENDED)), 'no guidance for a function already recorded');
});

test('the guidance never accepts an empty reason', async () => {
  await assert.rejects(
    scanSql(SQL, { config: { allow: [{ rule: 'RC002', object: INTENDED, reason: '...' }] } }),
    /needs a "reason"/,
  );
});

test('rules without an intended-use note render as before', async () => {
  const r = await scanSql('create table public.notes (id uuid primary key, body text);');
  assert.deepEqual(ids(r), ['RC001 public.notes']);
  assert.doesNotMatch(renderTerminal(r), /Meant to be public\?/);
});

// ── A grant to anon by name is a decision to review, not a default left open ──

const DEFINER = (name) => `
create function public.${name}(p_city text) returns table (name text, city text)
language sql stable security definer set search_path = ''
as $$ select s.name, s.city from public.stores s where s.city = p_city $$;`;
const STORES = `
create table public.stores (id uuid primary key, name text not null, city text not null);
alter table public.stores enable row level security;`;
const finding = (r, name) => r.findings.find((f) => f.name === `public.${name}(text)`);

test('PUBLIC revoked and anon granted by name: a warning, not a failed grade', async () => {
  const r = await scanSql(`${STORES}${DEFINER('find_store')}
    revoke all on function public.find_store(text) from public;
    grant execute on function public.find_store(text) to anon, authenticated;`);
  assert.equal(finding(r, 'find_store').severity, 'warning');
  assert.equal(r.grade.letter, 'B');
  assert.equal(r.doors.open, 0);
  assert.equal(r.counts.critical, 0);
  const out = renderTerminal(r);
  assert.match(out, /CHECK/);
  assert.match(out, /by name/);
  assert.ok(out.includes(allowLine('public.find_store(text)')));
  assert.doesNotMatch(out, /Anyone on the internet/);
});

test('recording the named grant with a reason clears it', async () => {
  const r = await scanSql(`${STORES}${DEFINER('find_store')}
    revoke all on function public.find_store(text) from public;
    grant execute on function public.find_store(text) to anon;`, {
    config: { allow: [{ rule: 'RC002', object: 'public.find_store(text)', reason: 'Returns store name and city only. Both are on the public website.' }] },
  });
  assert.deepEqual(ids(r), []);
  assert.equal(r.grade.letter, 'A');
});

test('default grants stay critical: nobody chose them', async () => {
  const r = await scanSql(`${STORES}${DEFINER('find_store')}`);
  assert.equal(finding(r, 'find_store').severity, 'critical');
  assert.equal(r.grade.letter, 'F');
});

test('a named anon grant while PUBLIC can still execute stays critical', async () => {
  const r = await scanSql(`${STORES}${DEFINER('find_store')}
    grant execute on function public.find_store(text) to anon;`);
  assert.equal(finding(r, 'find_store').severity, 'critical');
});

test('a blanket grant on all functions is not a grant by name', async () => {
  const r = await scanSql(`${STORES}${DEFINER('find_store')}
    revoke execute on all functions in schema public from public;
    grant execute on all functions in schema public to anon;`);
  assert.equal(finding(r, 'find_store').severity, 'critical');
});

test('a blanket grant after a named grant does not keep the lower severity', async () => {
  const r = await scanSql(`${STORES}${DEFINER('find_store')}${DEFINER('other_fn')}
    revoke execute on all functions in schema public from public;
    grant execute on function public.find_store(text) to anon;
    grant execute on all functions in schema public to anon;`);
  assert.equal(finding(r, 'find_store').severity, 'critical');
  assert.equal(finding(r, 'other_fn').severity, 'critical');
});

test('revoking the named grant closes the function', async () => {
  const r = await scanSql(`${STORES}${DEFINER('find_store')}
    revoke all on function public.find_store(text) from public;
    grant execute on function public.find_store(text) to anon;
    revoke execute on function public.find_store(text) from anon;`);
  assert.deepEqual(ids(r), []);
});

test('dropping and re-creating forgets the named grant', async () => {
  const r = await scanSql(`${STORES}${DEFINER('find_store')}
    revoke all on function public.find_store(text) from public;
    grant execute on function public.find_store(text) to anon;
    drop function public.find_store(text);${DEFINER('find_store')}`);
  assert.equal(finding(r, 'find_store').severity, 'critical');
});

test('CREATE OR REPLACE keeps the named grant, as Postgres keeps the privilege', async () => {
  const r = await scanSql(`${STORES}${DEFINER('find_store')}
    revoke all on function public.find_store(text) from public;
    grant execute on function public.find_store(text) to anon;
    ${DEFINER('find_store').replace('create function', 'create or replace function')}`);
  assert.equal(finding(r, 'find_store').severity, 'warning');
});
