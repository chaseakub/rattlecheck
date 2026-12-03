import assert from 'node:assert/strict';
import { copyFileSync, cpSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const fixture = fileURLToPath(new URL('./', import.meta.url));
const cli = fileURLToPath(new URL('../../bin/rattlecheck.js', import.meta.url));
const project = mkdtempSync(path.join(tmpdir(), 'rattlecheck-directory-'));

function check(expectedStatus) {
  const run = spawnSync(process.execPath, [cli, project, '--format', 'json'], { encoding: 'utf8' });
  if (run.error) throw run.error;
  assert.equal(run.status, expectedStatus, run.stderr || run.stdout);
  const report = JSON.parse(run.stdout);
  assert.equal(report.coverageOK, true);
  return report;
}

try {
  cpSync(path.join(fixture, 'supabase'), path.join(project, 'supabase'), { recursive: true });
  copyFileSync(path.join(fixture, 'rattlecheck.config.json'), path.join(project, 'rattlecheck.config.json'));
  const before = check(1);
  assert.equal(before.summary.total, 1);
  const [finding] = before.findings;
  assert.equal(finding.ruleId, 'RC007');
  assert.equal(finding.severity, 'high');
  console.log(`Before: ${finding.ruleId} (high) at ${finding.file}:${finding.line}`);
  console.log(finding.message);

  const fix = '002_narrow_members.sql';
  copyFileSync(path.join(fixture, fix), path.join(project, 'supabase', 'migrations', fix));
  const after = check(0);
  assert.equal(after.summary.total, 0);
  console.log('After narrowing the signed-in grant: 0 findings.');
} finally {
  rmSync(project, { recursive: true, force: true });
}
