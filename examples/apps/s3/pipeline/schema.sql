-- One database per run: the rows Steampipe collected, then the results.
-- s3_bucket.sql fills the first table, in this column order. The four settings
-- are 0 or 1; the last three columns are JSON, as AWS returns them.
CREATE TABLE s3_bucket (
  name TEXT, arn TEXT, account_id TEXT, region TEXT,
  block_public_acls INTEGER, block_public_policy INTEGER, ignore_public_acls INTEGER, restrict_public_buckets INTEGER,
  object_ownership_controls TEXT, acl TEXT, policy TEXT
);

-- The account's own four settings. It stays empty: Steampipe can't read them
-- from the emulator, because it puts the account ID in front of its address.
-- transform then judges each bucket alone, and the fix says that they weren't read.
CREATE TABLE s3_account_settings (
  account_id TEXT, block_public_acls INTEGER, block_public_policy INTEGER, ignore_public_acls INTEGER, restrict_public_buckets INTEGER
);

-- One row about the snapshot. collect writes the first three columns.
CREATE TABLE _snapshot_meta (
  captured_at TEXT, account_id TEXT, plugin_version TEXT,
  -- the table layout transform reads; change it when these tables change
  schema_version INTEGER NOT NULL DEFAULT 1
);

-- The JSON transform gave Stave, and what Stave found in it.
CREATE TABLE contract (json TEXT NOT NULL);
CREATE TABLE findings ( -- only of S3_CONTROLS, the controls this app collects the data for
  bucket TEXT NOT NULL, control TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
  PRIMARY KEY (bucket, control)
);
CREATE TABLE undecided (bucket TEXT NOT NULL, control TEXT NOT NULL); -- data is missing, so neither a finding nor a pass

-- The remediation library's fix for each finding.
CREATE TABLE fixes (
  bucket TEXT NOT NULL, control TEXT NOT NULL,
  problem TEXT NOT NULL, why TEXT NOT NULL,
  closes TEXT NOT NULL, commands TEXT NOT NULL, undo TEXT NOT NULL, -- JSON lists
  affects TEXT, -- a JSON list; null if empty
  details TEXT NOT NULL, -- the full explanation
  PRIMARY KEY (bucket, control)
);

-- What changed since the run before. compare.sql fills it, in make verify only.
CREATE TABLE change (
  bucket TEXT NOT NULL, control TEXT NOT NULL,
  status TEXT NOT NULL, -- GONE, NEW, STILL THERE, UNDECIDED or NOT FOUND
  title TEXT NOT NULL,
  PRIMARY KEY (bucket, control)
);

-- S3_CONTROLS in our own plain words.
CREATE TABLE plain (control TEXT PRIMARY KEY NOT NULL, short TEXT NOT NULL);
INSERT INTO plain VALUES
  ('CTL.S3.PUBLIC.001', 'Anyone can read its files'),
  ('CTL.S3.PUBLIC.LIST.001', 'Anyone can list its files');

-- The buckets that S3_CONTROLS could not all be decided on.
CREATE VIEW unchecked AS SELECT bucket, control FROM undecided JOIN plain USING (control);

-- What a person does, in order: every command is pasted in one shell. The
-- findings of one bucket have the same command, which is shown once.
CREATE VIEW step AS
SELECT * FROM (
  SELECT 1 AS number, 'Open the lab shell:' AS text, json_array('make shell') AS commands
  UNION ALL SELECT 2, 'Paste this, then type exit:', (SELECT json_group_array(value ORDER BY bucket, key) FROM (SELECT DISTINCT bucket, key, value FROM fixes, json_each(commands)))
  UNION ALL SELECT 3, 'Check that it worked:', json_array('make verify'))
 WHERE EXISTS (SELECT 1 FROM fixes);

-- How each bucket did in the second run. What is open counts first: it is NOT
-- FIXED even if something else is undecided. FIXED is only what is all gone.
CREATE VIEW outcome AS
SELECT row_number() OVER (ORDER BY verdict = 'FIXED', verdict <> 'NOT FIXED', bucket) AS n, *
  FROM (SELECT bucket, CASE WHEN max(status IN ('NEW', 'STILL THERE')) THEN 'NOT FIXED'
                            WHEN max(status = 'NOT FOUND') THEN 'NOT FOUND'
                            WHEN max(status = 'UNDECIDED') THEN 'UNDECIDED'
                            ELSE 'FIXED' END AS verdict
          FROM change GROUP BY bucket);

-- The two pages the programs print, 'before' and 'after' the fix, as
-- paragraphs in the order of n, part and k. lead starts the first line, gap
-- puts an empty line above, and a command is never wrapped.
CREATE VIEW paragraph AS
WITH problem AS (SELECT row_number() OVER (ORDER BY bucket, control) AS number, * FROM fixes)
SELECT 'before' AS page, 0 AS n, number AS part, 0 AS k, number > 1 AS gap, 'PROBLEM  ' AS lead, problem AS text, 0 AS is_command FROM problem
UNION ALL SELECT 'before', 0, number, 1, 1, '  Bucket  ', substr(bucket, instr(bucket, ':::') + 3), 0 FROM problem
UNION ALL SELECT 'before', 0, number, 2, 0, '  Why     ', why, 0 FROM problem
UNION ALL SELECT 'before', 1, 0, 0, 1, '', 'FIX IT', 0 WHERE EXISTS (SELECT 1 FROM fixes)
UNION ALL SELECT 'before', 1, number, 0, 1, printf('  %d. ', number), text, 0 FROM step
UNION ALL SELECT 'before', 1, number, 1 + key, 0, '     ', value, 1 FROM step, json_each(commands)
UNION ALL SELECT 'after', n, 0, 0, n > 1, verdict || iif(verdict = 'NOT FIXED', '', '  '),
                 CASE verdict WHEN 'FIXED' THEN 'Every problem with this bucket is gone'
                              WHEN 'UNDECIDED' THEN 'This app can''t tell whether this bucket is fixed'
                              WHEN 'NOT FOUND' THEN 'The new snapshot doesn''t have this bucket'
                              ELSE '' END, 0 FROM outcome
UNION ALL SELECT 'after', n, 1, 0, 1, '  Bucket      ', substr(bucket, instr(bucket, ':::') + 3), 0 FROM outcome
UNION ALL SELECT 'after', n, 2, k, k = 1, printf('  %-10s  ', CASE status WHEN 'GONE' THEN 'Gone' WHEN 'NEW' THEN 'New' WHEN 'UNDECIDED' THEN 'Undecided' ELSE 'Still open' END), text, 0
  FROM (SELECT o.n, c.status, coalesce(p.short, c.title) AS text, row_number() OVER (PARTITION BY c.bucket ORDER BY c.status <> 'GONE', c.control) AS k
          FROM change c JOIN outcome o USING (bucket) LEFT JOIN plain p USING (control) WHERE c.status <> 'NOT FOUND')
-- On both pages, last. The gap is an empty line after what is above it, if anything is.
UNION ALL SELECT page, 1e9, 0, row_number() OVER (PARTITION BY page ORDER BY bucket), above OR row_number() OVER (PARTITION BY page ORDER BY bucket) > 1, '',
                 'Could not check: ' || substr(bucket, instr(bucket, ':::') + 3) || '. Its objects can have their own public access, which this app doesn''t read.', 0
  FROM (SELECT DISTINCT bucket FROM unchecked),
       (SELECT 'before' AS page, EXISTS (SELECT 1 FROM fixes) AS above UNION ALL SELECT 'after', 1);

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
     explained AS ( -- each command once, told from the first finding it closes
       SELECT *, row_number() OVER (ORDER BY bucket) AS number,
              instr(details || char(10, 10), char(10, 10)) AS summary_end -- the summary is the first paragraph
         FROM (SELECT *, row_number() OVER (PARTITION BY bucket, commands ORDER BY control) AS choice FROM fixes) WHERE choice = 1),
     not_checked AS (SELECT DISTINCT bucket FROM unchecked)
SELECT line FROM (
  SELECT 0 AS n, printf('  %d buckets collected%s: %d at risk, %d with no problem found', count(*),
           iif((SELECT count(*) FROM not_checked) > 0, printf(', %d of them not fully checked', (SELECT count(*) FROM not_checked)), ''),
           (SELECT count(DISTINCT bucket) FROM findings),
           sum(arn NOT IN (SELECT bucket FROM findings UNION ALL SELECT bucket FROM not_checked))) AS line
    FROM s3_bucket
  UNION ALL
  SELECT 1, printf('  %-9s  %s  %s  %s', upper(severity), bucket, control, title)
    FROM findings
  UNION ALL
  SELECT 2, printf('  UNDECIDED  %s  %s  its objects can have ACLs of their own, which this app does not collect', bucket, control)
    FROM unchecked
  UNION ALL
  SELECT 3, printf('  %d other S3 controls were not decided, because this app does not collect the data they need', count(DISTINCT control))
    FROM undecided WHERE control NOT IN (SELECT control FROM plain) HAVING count(*) > 0
  UNION ALL
  SELECT 4, char(10) || '  How to fix' WHERE EXISTS (SELECT 1 FROM fixes)
  UNION ALL
  SELECT 4 + number, printf('  %d. %s
     Closes:      %s
     Run:         %s
     Undo:        %s
     Affects:     %s%s', number, substr(details, 1, summary_end - 1),
    (SELECT group_concat(bucket || '  ' || value, next_line ORDER BY key) FROM json_each(closes)),
    (SELECT group_concat(value, next_line ORDER BY key) FROM json_each(commands)),
    (SELECT group_concat(value, next_line ORDER BY key) FROM json_each(undo)),
    coalesce((SELECT group_concat(value, next_line ORDER BY key) FROM json_each(affects)), 'no other resource'),
    coalesce(char(10) || '     Check first: ' ||
             replace(nullif(substr(details, summary_end + 2), ''), char(10, 10), next_line), ''))
  FROM explained, layout
  UNION ALL
  SELECT 1e9, char(10) || 'What changed' WHERE EXISTS (SELECT 1 FROM change)
  UNION ALL
  SELECT 2e9, printf('  %-11s  %s  %s', status, bucket, control) FROM change)
ORDER BY n, line;
