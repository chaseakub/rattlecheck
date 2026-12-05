import { functionReach } from '../../model.js';
import { functionRef } from '../../sql/ident.js';
import { callerGuard, reviewOrder } from './caller-guard.js';

export default {
  id: 'RC002',
  target: 'supabase',
  severity: 'critical',
  title: 'SECURITY DEFINER function callable by anyone',
  summary:
    'A SECURITY DEFINER function runs with its owner\'s powers and skips row-level security. Postgres lets PUBLIC execute every new function by default, so unless that grant is revoked, anyone with your public key can call it over the API.',
  standards: { cwe: ['CWE-269', 'CWE-862'], nist80053: ['AC-3', 'AC-6'], cis: ['3.3', '6.8'] },

  check(model) {
    const checked = [];
    const findings = [];
    for (const f of model.functions.values()) {
      if (!f.isSecurityDefiner || f.isTrigger) continue;
      if (!model.exposedSchemas.includes(f.schema)) continue;
      checked.push(`function:${f.key}`);
      const reach = functionReach(model, f);
      if (!reach.public && !reach.anon) continue;
      const ref = functionRef(f);
      // Some functions are public on purpose (a store locator, a short-link
      // resolver). This says how to record the decision.
      const ifIntended = {
        note: `Meant to be public? Check that "${f.name}" returns only data anyone may see, then record why in rattlecheck.config.json under "allow":`,
        entry: JSON.stringify({ rule: 'RC002', object: f.key, reason: '...' }),
      };
      // PUBLIC is closed and a migration grants anon by name: somebody typed
      // this function's name next to "anon". That is a decision to review, not
      // a door left open by a default. A blanket grant never lands here.
      if (!reach.public && f.anonGrantNamed) {
        findings.push({
          object: `function:${f.key}`,
          name: f.key,
          file: f.file,
          line: f.line,
          severity: 'warning',
          detail: 'granted to anon by name',
          message: `${f.key} is SECURITY DEFINER. PUBLIC cannot execute it, and a migration grants EXECUTE to anon by name. It bypasses row-level security for signed-out callers.`,
          plain: `A migration lets signed-out visitors run the "${f.name}" function, by name. It runs with full database powers and skips your security rules, so check that it returns only what anyone may see.`,
          todo: 'Read what it returns and changes. Keep it if that is safe for a stranger, and record why.',
          fix: `-- If signed-out visitors should not call it:\nrevoke execute on function ${ref} from anon;\ngrant execute on function ${ref} to authenticated;`,
          ifIntended,
        });
        continue;
      }
      // Open to signed-out callers on paper, but the body turns them away.
      // Still worth closing, because the next edit to the body may not.
      const guard = callerGuard(f);
      if (guard) {
        const closeIt = `revoke execute on function ${ref} from public, anon;\ngrant execute on function ${ref} to authenticated;`;
        findings.push({
          object: `function:${f.key}`,
          name: f.key,
          file: f.file,
          line: f.line,
          severity: 'warning',
          detail: guard === 'refuses-signed-out' ? 'refuses signed-out callers' : 'answers only about the caller',
          message: guard === 'refuses-signed-out'
            ? `${f.key} is SECURITY DEFINER and executable by ${reach.public ? 'PUBLIC' : 'anon'}. Its first statement raises when auth.uid() is null.`
            : `${f.key} is SECURITY DEFINER and executable by ${reach.public ? 'PUBLIC' : 'anon'}. It returns one boolean from an EXISTS filtered on auth.uid().`,
          plain: guard === 'refuses-signed-out'
            ? `Signed-out visitors can call the "${f.name}" function, but its first line turns them away. The grant is wider than the function needs.`
            : `Signed-out visitors can call the "${f.name}" function, but it only answers yes or no about the person calling. The grant is wider than the function needs.`,
          todo: 'Close it to signed-out visitors anyway, so a later edit to the body cannot open it.',
          fix: closeIt,
        });
        continue;
      }
      findings.push({
        object: `function:${f.key}`,
        name: f.key,
        file: f.file,
        line: f.line,
        severity: 'critical',
        reviewOrder: reviewOrder(f),
        message: `${f.key} is SECURITY DEFINER and executable by ${reach.public ? 'PUBLIC' : 'anon'}. It bypasses row-level security for every caller.`,
        plain: `Anyone on the internet can run the "${f.name}" function. It runs with full database powers and skips your security rules, so whatever it can read or change, anyone can.`,
        todo: 'Stop the public from calling it. If signed-in users need it, allow only them.',
        fix: `revoke execute on function ${ref} from public, anon;\n-- Only if signed-in users should be able to call it:\ngrant execute on function ${ref} to authenticated;`,
        ifIntended,
      });
    }
    return { checked, findings };
  },
};
