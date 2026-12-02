# Who can read Maya’s email?

The directory lists Maya’s display name. Its row-level security policy allows signed-out visitors and signed-in members to browse listed profiles. Who also has permission to read her email? [Watch Line Fourteen, the 26-second captioned film](demo.mp4)

From the repository root with Node 20 or newer, run the comparison on this branch.

```sh
node examples/signed-in-directory/compare.mjs
```

The signed-out role can read ID and display name. The signed-in role has a table-wide grant on line 14 and can also read email on listed profiles. The example config declares email private for both roles. RC007 flags the signed-in grant. The second migration narrows it to ID and display name, which clears the finding.

The command uses a temporary copy of the SQL. The GitHub workflow also checks the effective column privileges on PostgreSQL 17. [Original migration](supabase/migrations/001_profiles.sql) · [Narrowed grant](002_narrow_members.sql) · [Rule details](../../docs/rules/RC007.md)

The film uses cello samples played by Jean Montes from the [University of Iowa Electronic Music Studios](https://theremin.music.uiowa.edu/MIScello.html).
