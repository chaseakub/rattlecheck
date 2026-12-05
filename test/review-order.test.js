// "Start here": ordering among critical RC002 findings. It never changes a severity.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanSql } from './helpers.js';
import { renderTerminal } from '../src/report/terminal.js';

const fn = (name, body, lang = 'sql') => `
create function public.${name}() returns void language ${lang} security definer set search_path = '' as $$ ${body} $$;`;
const SQL = `
create table public.orders (id uuid primary key, customer_id uuid, total integer);
alter table public.orders enable row level security;
${fn('a_reads', 'select 1 from public.orders')}
${fn('b_mentions_caller', 'delete from public.orders where customer_id = auth.uid()')}
${fn('c_wipes', 'delete from public.orders')}
${fn('d_reprices', 'update public.orders set total = 0')}`;

test('writers that never refer to the caller are listed first, and stay critical', async () => {
  const r = await scanSql(SQL);
  const rc2 = r.findings.filter((f) => f.rule === 'RC002');
  assert.deepEqual(rc2.map((f) => `${f.name} ${f.reviewOrder}`), [
    'public.c_wipes() 1', 'public.d_reprices() 1', 'public.a_reads() 2', 'public.b_mentions_caller() 3',
  ]);
  assert.ok(rc2.every((f) => f.severity === 'critical'));
  assert.equal(r.grade.letter, 'F');
});

test('the terminal names where to start and still prints every finding', async () => {
  const out = renderTerminal(await scanSql(SQL));
  assert.match(out, /Start here\. 2 functions of the 4 open to anyone change data and never look at who is calling:/);
  assert.ok(out.indexOf('public.c_wipes()') < out.indexOf('CRITICAL'));
  assert.equal(out.match(/CRITICAL/g).length, 4);
});

test('no Start here block for a short list', async () => {
  const out = renderTerminal(await scanSql(`${fn('c_wipes', 'delete from public.orders')}${fn('a_reads', 'select 1')}`));
  assert.doesNotMatch(out, /Start here/);
});

test('no Start here block when every function is in the first group', async () => {
  const out = renderTerminal(await scanSql(['w', 'x', 'y', 'z'].map((n) => fn(n, 'delete from public.orders')).join('')));
  assert.doesNotMatch(out, /Start here/);
});

test('a comment mentioning auth.uid() does not count as referring to the caller', async () => {
  const r = await scanSql(fn('c_wipes', '-- todo: check auth.uid()\n delete from public.orders'));
  assert.equal(r.findings.find((f) => f.rule === 'RC002').reviewOrder, 1);
});

// ── The same guidance for coding agents (MCP) and code scanning (SARIF) ──────
import { callTool } from '../src/mcp/server.js';
import { renderSarif } from '../src/report/sarif.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

test('MCP scan result tells an agent where to start and not to revoke a public function blindly', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'rattlecheck-mcp-'));
  fs.mkdirSync(path.join(root, 'supabase', 'migrations'), { recursive: true });
  fs.writeFileSync(path.join(root, 'supabase', 'migrations', '0001.sql'), SQL);
  try {
    const tools = (await import('../src/mcp/server.js')).TOOLS ?? [];
    const scanTool = tools.find((t) => /scan/.test(t.name))?.name ?? 'scan';
    const res = await callTool(scanTool, { path: root }, { cwd: root, env: {} });
    const text = res.content.map((c) => c.text).join('\n');
    assert.match(text, /Start here: 2 of the 4 functions open to anyone change data/);
    assert.match(text, /do not apply the fix/);
    assert.ok(text.includes('{"rule":"RC002","object":"public.c_wipes()","reason":"..."}'));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('SARIF carries the review order and the allow entry', async () => {
  const sarif = renderSarif(await scanSql(SQL));
  const wipes = sarif.runs[0].results.find((r) => r.properties.object === 'public.c_wipes()');
  assert.equal(wipes.properties.reviewOrder, 1);
  assert.equal(wipes.properties.allowEntry, '{"rule":"RC002","object":"public.c_wipes()","reason":"..."}');
  assert.equal(wipes.level, 'error');
});
