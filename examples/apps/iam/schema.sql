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
  advice TEXT NOT NULL, -- Stave's advice; stored for queries, not printed
  PRIMARY KEY (principal, control)
);

-- The policy statements transform found behind each open control.
CREATE TABLE evidence (
  principal TEXT NOT NULL, control TEXT NOT NULL, action TEXT NOT NULL, policy TEXT NOT NULL,
  statement TEXT NOT NULL, latent TEXT NOT NULL, undecided TEXT NOT NULL
);

-- The findings the program prints. LEFT JOIN: a finding without evidence still shows.
CREATE VIEW report AS
SELECT printf('  %-8s  %s  %s  %s', upper(f.severity), f.principal, f.control,
         coalesce(group_concat(DISTINCT e.action || ' via ' || e.policy
           || iif(e.latent = '', '', ' (latent: ' || e.latent || ')')
           || iif(e.undecided = '', '', ' (undecided: ' || e.undecided || ')')),
         'NO EVIDENCE')) AS line
FROM findings f LEFT JOIN evidence e USING (principal, control)
GROUP BY f.principal, f.control
ORDER BY f.principal, f.control;

-- The remediation library's answer for each finding.
CREATE TABLE fixes (
  principal TEXT NOT NULL, control TEXT NOT NULL,
  summary TEXT NOT NULL,
  commands TEXT, undo TEXT, affects TEXT, warnings TEXT, -- JSON lists; null if empty
  no_fix TEXT NOT NULL, -- why there is no safe command; '' if there is one
  PRIMARY KEY (principal, control)
);

-- The fixes the program prints. Findings with exactly the same commands are
-- one fix, told from its first finding: Affects is everyone else it changes.
CREATE VIEW how_to_fix AS
WITH numbered AS (
  SELECT *, dense_rank() OVER (ORDER BY first) AS n
  FROM (SELECT *, min(principal || ' ' || control) OVER (PARTITION BY commands) AS first
        FROM fixes WHERE no_fix = '')
), layout AS (SELECT char(10) || printf('%18s', '') AS next_line)
SELECT line FROM (
  SELECT 0 AS n, char(10) || '  How to fix' AS line WHERE EXISTS (SELECT 1 FROM fixes)
  UNION ALL
  SELECT f.n, printf('  %d. %s
     Closes:      %s
     Run:         %s
     Undo:        %s
     Affects:     %s%s', f.n, f.summary,
    (SELECT group_concat(g.principal || '  ' || g.control, next_line ORDER BY g.principal, g.control)
     FROM numbered g WHERE g.n = f.n),
    (SELECT group_concat(value, next_line ORDER BY key) FROM json_each(f.commands)),
    (SELECT group_concat(value, next_line ORDER BY key) FROM json_each(f.undo)),
    coalesce((SELECT group_concat(value, next_line ORDER BY value)
              FROM (SELECT DISTINCT a.value FROM numbered g, json_each(g.affects) a
                    WHERE g.n = f.n AND a.value <> f.principal)), 'no one else'),
    coalesce(char(10) || '     Check first: ' ||
             (SELECT group_concat(value, next_line ORDER BY key, principal)
              FROM (SELECT w.value, min(w.key) AS key, min(g.principal) AS principal
                    FROM numbered g, json_each(g.warnings) w WHERE g.n = f.n GROUP BY w.value)), ''))
  FROM numbered f, layout WHERE f.principal || ' ' || f.control = f.first
  UNION ALL
  SELECT 1e9, printf('  No safe command: %s  %s: %s', principal, control, no_fix) FROM fixes WHERE no_fix <> '')
ORDER BY n, line;
