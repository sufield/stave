-- One database per run: the rows Steampipe collected, then the results.
-- <table>.sql fills the first four tables, in this column order.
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
  permissions_boundary_arn TEXT, account_id TEXT,
  was_read INTEGER NOT NULL -- by GetRole, which gives the boundary
    CONSTRAINT "GetRole did not find a role that ListRoles did; if it was just deleted, run again" CHECK (was_read)
);
CREATE TABLE iam_group (
  arn TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL,
  inline_policies TEXT CHECK (json_type(inline_policies) = 'array'),
  attached_policy_arns TEXT CHECK (json_type(attached_policy_arns) = 'array')
);
CREATE TABLE iam_policy (arn TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, policy TEXT);

-- Every version of each customer-managed policy; utils/collect_policy_versions.go fills it.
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
  title TEXT NOT NULL, advice TEXT NOT NULL, -- Stave's name for the control, and its advice
  PRIMARY KEY (principal, control)
);

-- The policy statements transform found behind each open control.
CREATE TABLE evidence (
  principal TEXT NOT NULL, control TEXT NOT NULL, action TEXT NOT NULL, policy TEXT NOT NULL,
  statement TEXT NOT NULL, latent TEXT NOT NULL, undecided TEXT NOT NULL
);

-- The remediation library's answer for each finding.
CREATE TABLE fixes (
  principal TEXT NOT NULL, control TEXT NOT NULL,
  problem TEXT NOT NULL, why TEXT NOT NULL, -- '' if there is no safe command
  before TEXT, commands TEXT, undo TEXT, affects TEXT, notes TEXT, -- JSON lists; null if empty
  details TEXT NOT NULL, -- the full explanation, or the full reason there is no safe command
  no_fix TEXT NOT NULL, -- what to do when there is no safe command; '' if there is one
  PRIMARY KEY (principal, control)
);

-- What changed since the run before. compare.sql fills it, in make verify only.
CREATE TABLE change (
  principal TEXT NOT NULL, control TEXT NOT NULL,
  status TEXT NOT NULL, -- GONE, NEW or STILL THERE
  number INTEGER NOT NULL, rank INTEGER NOT NULL, -- as in problem: of the second run, or of the first if it is gone
  name TEXT NOT NULL, text TEXT NOT NULL, no_fix TEXT NOT NULL,
  is_deleted INTEGER NOT NULL, -- the user or role no longer exists
  PRIMARY KEY (principal, control)
);

-- Every finding in plain words. Findings with exactly the same commands are
-- one problem, with one number, told from the finding with the lowest rank.
-- Users come first.
CREATE VIEW problem AS
WITH ranked AS (
  SELECT f.principal, f.control, f.severity, iif(u.arn IS NULL, 'Role', 'User') AS kind, coalesce(u.name, r.name, f.principal) AS name,
         coalesce(nullif(x.problem, ''), f.title) AS text, coalesce(x.why, '') AS why,
         x.commands, coalesce(x.no_fix, '') AS no_fix,
         row_number() OVER (ORDER BY u.arn IS NULL, f.principal, f.control) AS rank
    FROM findings f LEFT JOIN fixes x USING (principal, control)
         LEFT JOIN iam_user u ON u.arn = f.principal LEFT JOIN iam_role r ON r.arn = f.principal)
SELECT *, dense_rank() OVER (ORDER BY first) AS number
  FROM (SELECT *, min(rank) OVER (PARTITION BY coalesce(commands, rank)) AS first FROM ranked);

-- Problems whose fix must wait: it writes the same policy as the fix of a
-- problem before it, but another document, so it would undo that one. The next
-- snapshot gives it a new command.
CREATE VIEW held AS
WITH written AS (
  SELECT number, value AS command, substr(value, 1, instr(value, ' --policy-document ')) AS target
    FROM problem, json_each(commands) WHERE rank = first AND instr(value, ' --policy-document ') > 0)
SELECT DISTINCT b.number FROM written a JOIN written b ON a.target = b.target AND a.command <> b.command AND a.number < b.number;

-- Commands that AWS may refuse once the ones before them have run: there may be
-- no room for one more Deny. It is the only check in Before that the screen shows,
-- because here one paste runs them all. Problems with the same warning share it.
CREATE VIEW warned AS
SELECT text, min(number) AS first, count(*) > 1 AS many, group_concat(number, ', ' ORDER BY number) AS numbers
  FROM (SELECT DISTINCT number, principal, b.value ->> 'Text' AS text
          FROM problem JOIN fixes x USING (principal, control), json_each(x.before) b
         WHERE b.value ->> 'Text' LIKE '%AWS may refuse this command%' AND number NOT IN (SELECT number FROM held))
 GROUP BY principal, text;

-- What a person does, in order: every command is pasted in one shell. Two
-- problems can need the same command; it runs once.
CREATE VIEW step AS
SELECT 1 AS number, 'Open the lab shell:' AS text, json_array('make shell') AS commands
UNION ALL SELECT 2, 'Paste this, then type exit:',
  (SELECT json_group_array(value ORDER BY number, key)
     FROM (SELECT value, min(number * 1000 + key) AS at, number, key FROM problem, json_each(commands)
            WHERE rank = first AND number NOT IN (SELECT number FROM held) GROUP BY value))
UNION ALL SELECT 3, 'Check that it worked:', json_array('make verify');

-- The second run is fixed when everything found before is gone and nothing is new.
CREATE VIEW verdict AS SELECT count(*) > 0 AND min(status = 'GONE') AS is_fixed FROM change;

-- One line for each problem in the second run. Findings of one problem that
-- did not all change the same way get a line for each way.
CREATE VIEW outcome AS
SELECT status, number, min(rank) AS rank, text, no_fix, -- SQLite: the other columns are from the row with the min
       (SELECT group_concat(name, ', ' ORDER BY rank)
          FROM (SELECT name || iif(is_deleted, ', deleted', '') AS name, min(rank) AS rank FROM change o
                 WHERE o.status = c.status AND o.number = c.number GROUP BY principal)) AS names
  FROM change c GROUP BY status, number;

-- The two pages the programs print, 'before' and 'after' the fix, as
-- paragraphs in the order of n and k. lead starts the first line, gap puts an
-- empty line above, and a command is never wrapped.
CREATE VIEW paragraph AS
SELECT 'before' AS page, number AS n, 0 AS k, number > 1 AS gap,
       iif((SELECT max(number) FROM problem) > 1, printf('PROBLEM %d  ', number), 'PROBLEM  ') AS lead, text, 0 AS is_command FROM problem WHERE rank = first
UNION ALL SELECT 'before', number, row_number() OVER one, row_number() OVER one = 1, '  ' || kind || '    ', name, 0
  FROM (SELECT number, kind, name, min(rank) AS rank FROM problem GROUP BY number, principal) WINDOW one AS (PARTITION BY number ORDER BY rank)
UNION ALL SELECT 'before', number, 1e6, 0, '  Why     ', why, 0 FROM problem WHERE rank = first AND why <> ''
UNION ALL SELECT 'before', number, 1e6 + 1, 0, '  No fix  ', no_fix, 0 FROM problem WHERE rank = first AND no_fix <> ''
-- FIX IT is on both pages, for what this run found. After a fix that worked, that is nothing.
UNION ALL SELECT page, n, k, gap, lead, text, is_command
  FROM (SELECT 'before' AS page UNION ALL SELECT 'after'),
       (SELECT 1e6 AS n, 0 AS k, 1 AS gap, '' AS lead, 'FIX IT' AS text, 0 AS is_command
        UNION ALL SELECT 1e6, number, number = min(number) OVER (), '  ', printf('Problem %d needs its own fix. make verify shows it next.', number), 0 FROM held
        UNION ALL SELECT 1e6, 1e6 + first, 1, '  ', printf('Problem%s %s: %s', iif(many, 's', ''), numbers, text), 0 FROM warned
        UNION ALL SELECT 1e6 + number, 0, 1, printf('  %d. ', number), text, 0 FROM step
        UNION ALL SELECT 1e6 + step.number, 1 + key, 0, '     ', value, 1 FROM step, json_each(commands))
 WHERE EXISTS (SELECT 1 FROM problem WHERE commands IS NOT NULL)
UNION ALL SELECT 'after', 0, 0, 0, iif(is_fixed, 'FIXED  ', 'NOT FIXED'), iif(is_fixed, 'Every problem is gone', ''), 0 FROM verdict
UNION ALL SELECT 'after', 1, row_number() OVER w, row_number() OVER w = 1,
                 printf('  %-10s  ', CASE status WHEN 'GONE' THEN 'Gone' WHEN 'NEW' THEN 'New' ELSE 'Still open' END),
                 iif(status <> 'GONE' AND (EXISTS (SELECT 1 FROM held) OR EXISTS (SELECT 1 FROM warned)), printf('Problem %d: ', number), '') -- the number that FIX IT uses
                      || text || iif((SELECT count(DISTINCT principal) FROM change) > 1 OR names LIKE '%, deleted', ' (' || names || ')', '')
                      || iif(status <> 'GONE' AND no_fix <> '', ': ' || no_fix, ''), 0
  FROM outcome WINDOW w AS (ORDER BY status = 'NEW', status <> 'GONE', number, rank);

-- The same pages as lines of at most 80 columns. A longer word stays whole.
CREATE VIEW screen AS
WITH RECURSIVE
word AS MATERIALIZED (
  SELECT page, pos, gap, lead, w.key AS at, w.value AS word
    FROM (SELECT row_number() OVER (ORDER BY page, n, k) AS pos, * FROM paragraph),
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
-- found and the policies behind it, how to fix it and, in the second run,
-- what changed.
CREATE VIEW details AS
WITH layout AS (SELECT char(10) || printf('%18s', '') AS next_line)
SELECT line FROM (
  -- LEFT JOIN: a finding without evidence still shows.
  SELECT 0 AS n, printf('  %-8s  %s  %s  %s', upper(f.severity), f.principal, f.control,
           coalesce(group_concat(DISTINCT e.action || ' via ' || e.policy
             || iif(e.latent = '', '', ' (latent: ' || e.latent || ')')
             || iif(e.undecided = '', '', ' (undecided: ' || e.undecided || ')')),
           'NO EVIDENCE')) AS line
    FROM findings f LEFT JOIN evidence e USING (principal, control) GROUP BY f.principal, f.control
  UNION ALL
  SELECT 1, char(10) || '  How to fix' WHERE EXISTS (SELECT 1 FROM fixes)
  UNION ALL
  SELECT 1 + p.number, printf('  %d. %s
     Closes:      %s
     Run:         %s
     Undo:        %s
     Affects:     %s%s', p.number, substr(x.details, 1, instr(x.details || char(10, 10), char(10, 10)) - 1), -- the first paragraph
    (SELECT group_concat(principal || '  ' || control, next_line ORDER BY rank) FROM problem WHERE number = p.number),
    (SELECT group_concat(value, next_line ORDER BY key) FROM json_each(x.commands)),
    (SELECT group_concat(value, next_line ORDER BY key) FROM json_each(x.undo)),
    coalesce((SELECT group_concat(value, next_line ORDER BY value)
                FROM (SELECT DISTINCT a.value FROM problem q JOIN fixes g USING (principal, control), json_each(g.affects) a
                       WHERE q.number = p.number AND a.value <> p.principal)), 'no one else'),
    coalesce(char(10) || '     Check first: ' ||
             (SELECT group_concat(text, next_line ORDER BY key, rank)
                FROM (SELECT (b.value ->> 'Text') || iif(b.value ->> 'Command' = '', '', next_line || '  ' || (b.value ->> 'Command')) AS text,
                             min(b.key) AS key, min(q.rank) AS rank
                        FROM problem q JOIN fixes g USING (principal, control), json_each(g.before) b WHERE q.number = p.number GROUP BY 1)), ''))
    FROM problem p JOIN fixes x USING (principal, control), layout WHERE p.rank = p.first AND p.commands IS NOT NULL
  UNION ALL
  SELECT 1e9, printf('  No safe command: %s  %s: %s', principal, control, details) FROM fixes WHERE no_fix <> ''
  UNION ALL
  SELECT 2e9, char(10) || 'What changed' WHERE EXISTS (SELECT 1 FROM change)
  UNION ALL
  SELECT 3e9, printf('  %-11s  %s  %s%s', status, principal, control, iif(is_deleted, ': it no longer exists', '')) FROM change)
ORDER BY n, line;
