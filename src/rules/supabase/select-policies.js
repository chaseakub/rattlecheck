// Only literal denials prove that a policy can never return a row. Other
// predicates may expose a subset, and a column grant applies to each visible row.
function deniesAllRows(policy) {
  const expression = policy.using?.toLowerCase().replace(/[\s()]/g, '');
  return ['false', 'false::boolean', "'f'::boolean", 'null', 'null::boolean', '1=0'].includes(expression);
}

// A row must pass at least one permissive policy and every restrictive policy.
export function readableSelectPolicies(table, role) {
  const policies = [...table.policies.values()].filter(policy =>
    ['SELECT', 'ALL'].includes(policy.cmd) && (policy.roles.includes(role) || policy.roles.includes('public')));
  if (!policies.some(p => p.permissive && !deniesAllRows(p))) return [];
  if (policies.some(p => !p.permissive && deniesAllRows(p))) return [];
  return policies;
}
