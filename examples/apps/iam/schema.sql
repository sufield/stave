-- One database per lab: the rows Steampipe collected, then the results.
-- queries/<table>.sql fills the first four tables, in this column order.
-- Lists and policy documents are JSON text, as Steampipe returns them. The
-- checks matter: transform would read a list that is not one as empty.
CREATE TABLE iam_user (
  arn TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL,
  "groups" TEXT CHECK (json_type("groups") = 'array'),
  inline_policies TEXT CHECK (json_type(inline_policies) = 'array'),
  attached_policy_arns TEXT CHECK (json_type(attached_policy_arns) = 'array'),
  permissions_boundary_arn TEXT, account_id TEXT
);
CREATE TABLE iam_role (
  arn TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL,
  assume_role_policy TEXT,
  inline_policies TEXT CHECK (json_type(inline_policies) = 'array'),
  attached_policy_arns TEXT CHECK (json_type(attached_policy_arns) = 'array'),
  permissions_boundary_arn TEXT, account_id TEXT
);
CREATE TABLE iam_group (
  arn TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL,
  inline_policies TEXT CHECK (json_type(inline_policies) = 'array'),
  attached_policy_arns TEXT CHECK (json_type(attached_policy_arns) = 'array')
);
CREATE TABLE iam_policy (arn TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, policy TEXT);

-- Every version of each customer-managed policy; versions.go fills it.
CREATE TABLE iam_policy_version (
  policy_arn TEXT NOT NULL, version_id TEXT NOT NULL, is_default INTEGER NOT NULL, document TEXT,
  PRIMARY KEY (policy_arn, version_id)
);

-- One row about the snapshot. collect writes the first three columns.
CREATE TABLE _snapshot_meta (
  captured_at TEXT, account_id TEXT, plugin_version TEXT,
  -- the table layout transform reads; change it when these tables change
  schema_version INTEGER NOT NULL DEFAULT 2
);

-- The JSON transform gave Stave, and what Stave found in it.
CREATE TABLE contract (json TEXT NOT NULL);
CREATE TABLE findings (
  principal TEXT NOT NULL, control TEXT NOT NULL, severity TEXT NOT NULL,
  fix TEXT NOT NULL, -- Stave's advice; stored for queries, not printed
  PRIMARY KEY (principal, control)
);

-- The policy statements transform found behind each open control.
CREATE TABLE evidence (
  principal TEXT NOT NULL, control TEXT NOT NULL, action TEXT NOT NULL, policy TEXT NOT NULL,
  statement TEXT NOT NULL, latent TEXT NOT NULL, undecided TEXT NOT NULL
);

-- What the program prints. LEFT JOIN: a finding without evidence still shows.
CREATE VIEW report AS
SELECT printf('  %-8s  %s  %s  %s', upper(f.severity), f.principal, f.control,
         coalesce(group_concat(DISTINCT e.action || ' via ' || e.policy
           || iif(e.latent = '', '', ' (latent: ' || e.latent || ')')
           || iif(e.undecided = '', '', ' (undecided: ' || e.undecided || ')')),
         'NO EVIDENCE')) AS line
FROM findings f LEFT JOIN evidence e USING (principal, control)
GROUP BY f.principal, f.control
ORDER BY f.principal, f.control;
