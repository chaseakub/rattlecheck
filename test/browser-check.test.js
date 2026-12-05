// The browser check page: which dropped files it picks, and that the built
// page can load the scanner's own files with nothing but a browser.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { pickPaths, nameIn } from '../public/review/check/pick.js';
import { scan } from '../src/scan.js';
import { scanStatic } from '../src/core.js';

const project = fileURLToPath(new URL('../', import.meta.url));

test('prefers supabase/migrations over other folders of SQL', () => {
  const picked = pickPaths([
    'app/seed/seed.sql',
    'app/supabase/migrations/20260201_b.sql',
    'app/supabase/migrations/20260101_a.sql',
    'app/supabase/config.toml',
    'app/rattlecheck.config.json',
    'app/README.md',
  ]);
  assert.equal(picked.dir, 'app/supabase/migrations');
  assert.deepEqual(picked.sql, ['app/supabase/migrations/20260101_a.sql', 'app/supabase/migrations/20260201_b.sql']);
  assert.equal(picked.config, 'app/rattlecheck.config.json');
  assert.equal(picked.toml, 'app/supabase/config.toml');
  assert.equal(picked.elsewhere, 1);
  assert.equal(nameIn(picked.dir, picked.sql[0]), '20260101_a.sql');
});

test('takes a dropped migrations folder, or loose files, as they are', () => {
  const folder = pickPaths(['migrations/002.sql', 'migrations/001.sql']);
  assert.equal(folder.dir, 'migrations');
  assert.deepEqual(folder.sql, ['migrations/001.sql', 'migrations/002.sql']);
  assert.equal(folder.config, null);

  const loose = pickPaths(['b.sql', 'a.sql', 'rattlecheck.config.json']);
  assert.equal(loose.dir, '');
  assert.deepEqual(loose.sql, ['a.sql', 'b.sql']);
  assert.equal(loose.config, 'rattlecheck.config.json');
});

test('never picks SQL out of node_modules, and says so when there is none', () => {
  assert.equal(pickPaths(['node_modules/pkg/migrations/001.sql', 'notes.txt']), null);
  const picked = pickPaths(['node_modules/pkg/supabase/migrations/001.sql', 'db\\migrations\\001.sql']);
  assert.equal(picked.dir, 'db/migrations');
  assert.deepEqual(picked.sql, ['db\\migrations\\001.sql']);
  assert.equal(picked.elsewhere, 0);
});

let site;
before(() => {
  site = fs.mkdtempSync(path.join(os.tmpdir(), 'rattlecheck-site-'));
  execFileSync(process.execPath, [path.join(project, 'scripts/build-review-demo.mjs'), site], { stdio: 'pipe' });
});
after(() => fs.rmSync(site, { recursive: true, force: true }));

test('the built page allows its import map by hash and forbids outgoing requests', () => {
  const html = fs.readFileSync(path.join(site, 'check/index.html'), 'utf8');
  const importMap = /<script type="importmap">([^<]+)<\/script>/.exec(html)[1];
  const policy = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html)[1];
  assert.ok(policy.includes(`'sha256-${createHash('sha256').update(importMap).digest('base64')}'`));
  assert.ok(policy.includes("connect-src 'none'"));
  assert.ok(policy.includes("default-src 'none'"));
  assert.ok(!/unsafe-inline|unsafe-eval/.test(policy));
});

test('every file the page imports is shipped, and every node: import is mapped', () => {
  const check = path.join(site, 'check');
  const html = fs.readFileSync(path.join(check, 'index.html'), 'utf8');
  const mapped = JSON.parse(/<script type="importmap">([^<]+)<\/script>/.exec(html)[1]).imports;
  const seen = new Set();
  const queue = [path.join(check, 'check.js')];
  while (queue.length) {
    const file = queue.pop();
    if (seen.has(file)) continue;
    seen.add(file);
    assert.ok(fs.existsSync(file), `${path.relative(site, file)} is imported but not shipped`);
    const source = fs.readFileSync(file, 'utf8');
    for (const [, spec] of source.matchAll(/^\s*(?:import|export)\s[^'"]*?from\s+['"]([^'"]+)['"]/gm)) {
      if (spec.startsWith('.')) queue.push(path.resolve(path.dirname(file), spec));
      else {
        assert.ok(spec in mapped, `${path.relative(site, file)} imports ${spec}, which a browser cannot load`);
        queue.push(path.resolve(check, mapped[spec]));
      }
    }
  }
  assert.ok(seen.has(path.join(check, 'src/core.js')));
  // The command line reads its version from package.json on disk. The page must not need it.
  assert.ok(!seen.has(path.join(check, 'src/version.js')));
});

test('the page grades its example exactly as the command line does', async () => {
  const { default: example } = await import(pathToFileURL(path.join(site, 'check/example.js')).href);
  const picked = pickPaths(example.map((f) => f.path));
  const page = scanStatic({
    migrations: picked.sql.map((p) => ({ file: nameIn(picked.dir, p), sql: example.find((f) => f.path === p).text })),
    fileOf: (f) => `${picked.dir}/${f}`,
  });
  const cli = await scan({ root: path.join(project, 'examples/open-doors') });
  assert.equal(page.grade.letter, cli.grade.letter);
  assert.deepEqual(page.doors, cli.doors);
  assert.deepEqual(page.findings.map((f) => [f.rule, f.name, f.file, f.line]), cli.findings.map((f) => [f.rule, f.name, f.file, f.line]));
});

test('the page has a share image of its own, and it is shipped', () => {
  const html = fs.readFileSync(path.join(site, 'check/index.html'), 'utf8');
  for (const tag of ['property="og:image"', 'name="twitter:image"']) {
    const url = new RegExp(`<meta ${tag} content="([^"]+)"`).exec(html)[1];
    assert.equal(url, 'https://chaseakub.github.io/rattlecheck/check/preview.png');
  }
  assert.match(html, /name="twitter:card" content="summary_large_image"/);
  const png = fs.readFileSync(path.join(site, 'check/preview.png'));
  // PNG header, then the IHDR width and height.
  assert.equal(png.readUInt32BE(16), 1200);
  assert.equal(png.readUInt32BE(20), 630);
});
