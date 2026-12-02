import { readColumnLocation, tableExposure, tableSelectScope } from '../../model.js';
import { qualified, quoteIdent } from '../../sql/ident.js';
import { readableSelectPolicies } from './select-policies.js';

export default {
  id: 'RC007',
  target: 'supabase',
  severity: 'high',
  title: 'Signed-in SELECT includes a column marked private',
  summary: 'A signed-in user has permission to read a field that the project marked private for the authenticated role.',
  standards: { cwe: ['CWE-200'], nist80053: ['AC-3', 'AC-6'], cis: ['3.3'] },

  check(model, config = {}) {
    const checked = [];
    const findings = [];
    for (const [key, names] of Object.entries(config.authenticatedPrivateColumns ?? {})) {
      const table = model.tables.get(key);
      if (!names.length || !table?.rls || !tableExposure(model, table).authenticated) continue;
      const scope = tableSelectScope(table, 'authenticated');
      if ((!scope.all && !scope.columns.size) || !readableSelectPolicies(table, 'authenticated').length) continue;

      checked.push(`table:${key}`);
      const ref = qualified(table.schema, table.name);
      for (const name of new Set(names)) {
        if (!table.columns.has(name) || (!scope.all && !scope.columns.has(name))) continue;
        const field = `${ref}.${quoteIdent(name)}`;
        findings.push({
          object: `table:${key}`, name: field, detail: name, ...readColumnLocation(table, name, 'authenticated'),
          severity: 'high',
          message: `The authenticated role has ${scope.all ? 'table-wide' : 'column-level'} SELECT on ${ref}. It includes ${quoteIdent(name)} for rows visible under its SELECT policies.`,
          plain: `Signed-in users have permission to read ${field} on any row visible to them.`,
          todo: 'Your config marks this column private for signed-in users. Narrow SELECT to the fields they should see.',
          fix: '-- Review direct grants to authenticated and grants inherited from PUBLIC.\n-- Revoke access to the private field, then grant SELECT only on the approved columns.',
        });
      }
    }
    return { checked, findings };
  },
};
