-- One database per run: the rows Steampipe collected, then the results.
-- ec2_instance.sql fills the first table, in this column order.
-- network_interfaces and metadata_options are JSON, as AWS returns them.
CREATE TABLE ec2_instance (
  instance_id TEXT, arn TEXT, account_id TEXT, region TEXT, state TEXT, public_ip TEXT,
  network_interfaces TEXT, metadata_options TEXT, instance_profile_arn TEXT
);

-- One row about the snapshot. collect writes the first three columns.
CREATE TABLE _snapshot_meta (
  captured_at TEXT, account_id TEXT, plugin_version TEXT,
  -- the table layout transform reads; change it when these tables change
  schema_version INTEGER NOT NULL DEFAULT 1
);

-- The JSON transform gave Stave, and what Stave found in it.
CREATE TABLE contract (json TEXT NOT NULL);
CREATE TABLE findings ( -- only of EC2_CONTROLS, the controls this app collects the data for
  instance TEXT NOT NULL, control TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
  PRIMARY KEY (instance, control)
);
CREATE TABLE undecided (instance TEXT NOT NULL, control TEXT NOT NULL); -- other controls: their data is missing, so neither a finding nor a pass

-- Findings that are worse together, and the controls that caused each chain.
CREATE TABLE chains (
  instance TEXT NOT NULL, chain TEXT NOT NULL, severity TEXT NOT NULL, description TEXT NOT NULL,
  PRIMARY KEY (instance, chain)
);
CREATE TABLE chain_controls (
  instance TEXT NOT NULL, chain TEXT NOT NULL, control TEXT NOT NULL,
  PRIMARY KEY (instance, chain, control)
);

-- The remediation library's answer for each finding.
CREATE TABLE fixes (
  instance TEXT NOT NULL, control TEXT NOT NULL,
  problem TEXT NOT NULL, why TEXT NOT NULL, role TEXT NOT NULL, -- '' if there is none
  commands TEXT, undo TEXT, affects TEXT, -- JSON lists; null if empty
  details TEXT NOT NULL, -- the full explanation, or the full reason there is no safe command
  no_fix TEXT NOT NULL, -- what to do when there is no safe command; '' if there is one
  PRIMARY KEY (instance, control)
);

-- What changed since the run before. compare.sql fills it, in make verify only.
CREATE TABLE change (
  instance TEXT NOT NULL, name TEXT NOT NULL, is_chain INTEGER NOT NULL,
  status TEXT NOT NULL, -- GONE, NEW or STILL THERE
  short TEXT NOT NULL, fixed TEXT, no_fix TEXT NOT NULL,
  PRIMARY KEY (instance, name)
);

-- Our own plain words, where the remediation library has none.
CREATE TABLE plain (control TEXT PRIMARY KEY NOT NULL, short TEXT NOT NULL, fixed TEXT NOT NULL);
INSERT INTO plain VALUES
  ('CTL.EC2.IMDSV2.001', 'IMDSv1 allowed', 'This server now asks for a token'),
  ('CTL.EC2.PUBLIC.001', 'Public IP', 'This server no longer has a public IP');

-- Every finding and every chain, in plain words.
CREATE VIEW problem AS
SELECT f.instance, f.control AS name, 0 AS is_chain, coalesce(p.short, f.title) AS short, coalesce(x.no_fix, '') AS no_fix,
       iif(x.role <> '', 'An attacker can no longer steal the role''s keys without a token',
           coalesce(p.fixed, 'No longer true: ' || f.title)) AS fixed
  FROM findings f LEFT JOIN fixes x USING (instance, control) LEFT JOIN plain p USING (control)
UNION ALL
SELECT instance, chain, 1, 'The attack chain', '', NULL FROM chains;

-- Each problem that has a fix, in the order of the commands.
CREATE VIEW fixable AS
SELECT row_number() OVER (ORDER BY instance, control) AS number, * FROM fixes WHERE no_fix = '';

-- What a person does, in order: every command is pasted in one shell.
CREATE VIEW step AS
SELECT 1 AS number, 'Open the lab shell:' AS text, json_array('make shell') AS commands
UNION ALL SELECT 2, 'Paste this, then type exit:', (SELECT json_group_array(value ORDER BY instance, control, key) FROM fixes, json_each(commands))
UNION ALL SELECT 3, 'Check that it worked:', json_array('make verify');

-- How each server did in the second run. It is fixed when something is gone
-- and nothing that has a fix is left. Again one problem for its heading.
CREATE VIEW outcome AS
SELECT row_number() OVER (ORDER BY is_fixed, instance) AS n, count(*) OVER () AS total, *
  FROM (SELECT *, row_number() OVER (PARTITION BY instance ORDER BY is_chain, status <> 'GONE', no_fix <> '', name) AS choice
          FROM (SELECT *, max(status = 'GONE') OVER one AND NOT max(status <> 'GONE' AND no_fix = '') OVER one AS is_fixed,
                       NOT EXISTS (SELECT 1 FROM ec2_instance i WHERE i.arn = c.instance AND i.state NOT IN ('terminated', 'shutting-down')) AS is_deleted
                  FROM change c WINDOW one AS (PARTITION BY instance)))
 WHERE choice = 1;

-- The two pages the programs print, 'before' and 'after' the fix, as
-- paragraphs in the order of n, part and k. lead starts the first line, gap
-- puts an empty line above, and a command is never wrapped.
CREATE VIEW paragraph AS
SELECT 'before' AS page, 0 AS n, number AS part, 0 AS k, number > 1 AS gap, 'PROBLEM  ' AS lead, problem AS text, 0 AS is_command FROM fixable
UNION ALL SELECT 'before', 0, number, 1, 1, '  Server  ', substr(instance, instr(instance, '/') + 1), 0 FROM fixable
UNION ALL SELECT 'before', 0, number, 2, 0, '  Why     ', -- the library reads no ports either, but says so only in details
                 replace(why, 'whoever can reach the server.', 'whoever can reach the server. This app doesn''t check which ports are open.'), 0 FROM fixable
UNION ALL SELECT 'before', 1, 0, 0, 1, '', 'FIX IT', 0
UNION ALL SELECT 'before', 1, number, 0, 1, printf('  %d. ', number), text, 0 FROM step
UNION ALL SELECT 'before', 1, number, 1 + key, 0, '     ', value, 1 FROM step, json_each(commands)
UNION ALL SELECT 'after', n, 0, 0, n > 1, iif(is_fixed, 'FIXED  ', 'NOT FIXED'),
                 CASE WHEN NOT is_fixed THEN '' WHEN is_deleted THEN 'This server no longer exists' ELSE fixed END, 0 FROM outcome
UNION ALL SELECT 'after', n, 1, 0, 1, '  Server      ', substr(instance, instr(instance, '/') + 1), 0 FROM outcome WHERE total > 1
UNION ALL SELECT 'after', n, 2, k, k = 1, printf('  %-10s  ', CASE status WHEN 'GONE' THEN 'Gone' WHEN 'NEW' THEN 'New' ELSE 'Still open' END),
                 short || iif(status <> 'GONE' AND no_fix <> '', ': ' || no_fix, ''), 0
  FROM (SELECT o.n, c.*, row_number() OVER (PARTITION BY c.instance ORDER BY c.status <> 'GONE', c.no_fix <> '', c.is_chain, c.name) AS k
          FROM change c JOIN outcome o USING (instance));

-- The same pages as lines of at most 80 columns. A longer word stays whole.
CREATE VIEW screen AS
WITH RECURSIVE
word AS MATERIALIZED (
  SELECT page, pos, gap, lead, w.key AS at, w.value AS word
    FROM (SELECT row_number() OVER (ORDER BY page, n, part, k) AS pos, * FROM paragraph),
         json_each(iif(is_command, json_array(text), '[' || replace(json_quote(text), ' ', '","') || ']')) w),
filled AS ( -- one more word in each row, on this line or the next
  SELECT page, pos, gap, lead, at, 1 AS row, lead || word AS line FROM word WHERE at = 0
  UNION ALL
  SELECT f.page, f.pos, f.gap, f.lead, w.at,
         f.row + (length(f.line) + 1 + length(w.word) > 80),
         iif(length(f.line) + 1 + length(w.word) > 80, printf('%*s', length(f.lead), ''), f.line || ' ') || w.word
    FROM filled f JOIN word w ON w.pos = f.pos AND w.at = f.at + 1)
SELECT page, iif(gap AND row = 1, char(10), '') || line AS line
  FROM (SELECT *, max(at) FROM filled GROUP BY pos, row) -- SQLite: the other columns are from the row with the max
 ORDER BY pos, row;

-- Everything, with ARNs, control IDs and the full explanations: what was
-- found, how to fix it and, in the second run, what changed.
CREATE VIEW details AS
WITH layout AS (SELECT char(10) || printf('%18s', '') AS next_line),
     explained AS (SELECT *, row_number() OVER (ORDER BY instance, control) AS number,
                          instr(details || char(10, 10), char(10, 10)) AS summary_end -- the summary is the first paragraph
                     FROM fixes WHERE no_fix = '')
SELECT line FROM (
  SELECT 0 AS n, printf('  %d instances collected%s: %d at risk, %d with no problem found', count(*),
           iif(sum(state IN ('terminated', 'shutting-down')) > 0,
               printf(', %d of them terminated', sum(state IN ('terminated', 'shutting-down'))), ''),
           (SELECT count(DISTINCT instance) FROM problem), sum(state NOT IN ('terminated', 'shutting-down') AND arn NOT IN (SELECT instance FROM problem))) AS line
    FROM ec2_instance
  UNION ALL
  SELECT 1, printf('  %-8s  %s  %s  %s', upper(severity), instance, control, title)
    FROM findings
  UNION ALL
  SELECT 2, printf('  %-8s  %s  %s  attack chain, because of %s. At risk: %s', upper(c.severity), c.instance, c.chain,
           (SELECT group_concat(control, ' and ' ORDER BY control) FROM chain_controls k
             WHERE k.instance = c.instance AND k.chain = c.chain),
           iif(coalesce(i.instance_profile_arn, '') = '', 'no role today, because the instance has no instance profile',
               'the role in instance profile ' || i.instance_profile_arn))
    FROM chains c LEFT JOIN ec2_instance i ON i.arn = c.instance
  UNION ALL
  SELECT 3, printf('  %d other EC2 controls were not decided, because this app does not collect the data they need', count(DISTINCT control))
    FROM undecided HAVING count(*) > 0
  UNION ALL
  SELECT 4, char(10) || '  How to fix' WHERE EXISTS (SELECT 1 FROM fixes)
  UNION ALL
  SELECT 4 + number, printf('  %d. %s
     Closes:      %s  %s
     Run:         %s
     Undo:        %s
     Affects:     %s%s', number, substr(details, 1, summary_end - 1), instance, control,
    (SELECT group_concat(value, next_line ORDER BY key) FROM json_each(commands)),
    (SELECT group_concat(value, next_line ORDER BY key) FROM json_each(undo)),
    coalesce((SELECT group_concat(value, next_line ORDER BY key) FROM json_each(affects)), 'no other resource'),
    coalesce(char(10) || '     Check first: ' ||
             replace(nullif(substr(details, summary_end + 2), ''), char(10, 10), next_line), ''))
  FROM explained, layout
  UNION ALL
  SELECT 1e9, printf('  No safe command: %s: %s', control, details) FROM fixes WHERE no_fix <> ''
  UNION ALL
  SELECT 2e9, char(10) || 'What changed' WHERE EXISTS (SELECT 1 FROM change)
  UNION ALL
  SELECT 3e9, printf('  %-11s  %s  %s%s', status, instance, name,
           CASE WHEN status = 'GONE' AND NOT EXISTS (SELECT 1 FROM ec2_instance i WHERE i.arn = c.instance
                                                        AND i.state NOT IN ('terminated', 'shutting-down'))
                THEN ': the instance no longer exists'
                WHEN status <> 'GONE' -- why it stays, when there is no command for it
                THEN coalesce((SELECT ': ' || f.details FROM fixes f
                               WHERE f.instance = c.instance AND f.control = c.name AND f.no_fix <> ''), '')
                ELSE '' END)
    FROM change c
  UNION ALL
  SELECT 4e9, char(10) || CASE
           WHEN max(is_chain AND status <> 'GONE') THEN 'The attack chain is still there.'
           WHEN max(is_chain) THEN 'The attack chain is gone. This is about that chain only, not the rest of the account.'
           ELSE 'There was no attack chain in either run.' END
    FROM change HAVING count(*) > 0)
ORDER BY n, line;
