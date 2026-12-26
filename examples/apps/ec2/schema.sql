-- One database per run: the rows Steampipe collected, then the results.
-- queries/ec2_instance.sql fills the first table, in this column order.
-- network_interfaces and metadata_options are JSON, as AWS returns them.
CREATE TABLE ec2_instance (
  instance_id TEXT, arn TEXT, account_id TEXT, region TEXT, state TEXT, public_ip TEXT,
  network_interfaces TEXT, metadata_options TEXT, instance_profile_arn TEXT
);

-- One row about the snapshot. preprocess writes the first three columns.
CREATE TABLE _snapshot_meta (
  captured_at TEXT, account_id TEXT, plugin_version TEXT,
  -- the table layout transform reads; change it when these tables change
  schema_version INTEGER NOT NULL DEFAULT 1
);

-- The JSON transform gave Stave, and what Stave found in it.
CREATE TABLE contract (json TEXT NOT NULL);
CREATE TABLE checked (control TEXT PRIMARY KEY NOT NULL); -- the controls this app collects the data for
CREATE TABLE findings (
  instance TEXT NOT NULL, control TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
  PRIMARY KEY (instance, control)
);
CREATE TABLE undecided (instance TEXT NOT NULL, control TEXT NOT NULL); -- data is missing: neither a finding nor a pass

-- Findings that are worse together, and the controls that caused each chain.
CREATE TABLE chains (
  instance TEXT NOT NULL, chain TEXT NOT NULL, severity TEXT NOT NULL, description TEXT NOT NULL,
  PRIMARY KEY (instance, chain)
);
CREATE TABLE chain_controls (
  instance TEXT NOT NULL, chain TEXT NOT NULL, control TEXT NOT NULL,
  PRIMARY KEY (instance, chain, control)
);

-- The findings the program prints: the checked controls, the chains, and how
-- much Stave could not decide.
CREATE VIEW report AS
SELECT line FROM (
  SELECT 0 AS n, printf('  %d instances collected%s', count(*),
           iif(sum(state IN ('terminated', 'shutting-down')) > 0,
               printf(', %d of them terminated', sum(state IN ('terminated', 'shutting-down'))), '')) AS line
    FROM ec2_instance
  UNION ALL
  SELECT 1, printf('  %-8s  %s  %s  %s', upper(severity), instance, control, title)
    FROM findings JOIN checked USING (control)
  UNION ALL
  SELECT 2, printf('  %-8s  %s  %s  attack chain, because of %s. At risk: %s', upper(c.severity), c.instance, c.chain,
           (SELECT group_concat(control, ' and ' ORDER BY control) FROM chain_controls k
             WHERE k.instance = c.instance AND k.chain = c.chain),
           iif(coalesce(i.instance_profile_arn, '') = '', 'no role today, because the instance has no instance profile',
               'the role in instance profile ' || i.instance_profile_arn))
    FROM chains c LEFT JOIN ec2_instance i ON i.arn = c.instance
  UNION ALL
  SELECT 3, printf('  %d other EC2 controls were not decided, because this app does not collect the data they need', count(DISTINCT control))
    FROM undecided WHERE control NOT IN (SELECT control FROM checked))
ORDER BY n, line;

-- The remediation library's answer for each finding.
CREATE TABLE fixes (
  instance TEXT NOT NULL, control TEXT NOT NULL,
  summary TEXT NOT NULL,
  commands TEXT, undo TEXT, affects TEXT, warnings TEXT, -- JSON lists; null if empty
  no_fix TEXT NOT NULL, -- why there is no safe command; '' if there is one
  PRIMARY KEY (instance, control)
);

-- The fixes the program prints.
CREATE VIEW how_to_fix AS
WITH layout AS (SELECT char(10) || printf('%18s', '') AS next_line)
SELECT line FROM (
  SELECT 0 AS n, char(10) || '  How to fix' AS line WHERE EXISTS (SELECT 1 FROM fixes)
  UNION ALL
  SELECT row_number() OVER (ORDER BY instance, control), printf('  %d. %s
     Closes:      %s  %s
     Run:         %s
     Undo:        %s
     Affects:     %s%s', row_number() OVER (ORDER BY instance, control), summary, instance, control,
    (SELECT group_concat(value, next_line ORDER BY key) FROM json_each(commands)),
    (SELECT group_concat(value, next_line ORDER BY key) FROM json_each(undo)),
    coalesce((SELECT group_concat(value, next_line ORDER BY key) FROM json_each(affects) WHERE value IS NOT NULL), 'no other resource'),
    coalesce(char(10) || '     Check first: ' ||
             (SELECT group_concat(value, next_line ORDER BY key) FROM json_each(warnings) WHERE value IS NOT NULL), ''))
  FROM fixes, layout WHERE no_fix = ''
  UNION ALL
  SELECT 1e9, printf('  No safe command: %s: %s', control, no_fix) FROM fixes WHERE no_fix <> '')
ORDER BY n, line;
