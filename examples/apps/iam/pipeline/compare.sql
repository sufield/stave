-- What changed between two runs: was is the database of the first run, main
-- of the second. One row per finding in either. One still there has the
-- words and number of the second run, as FIX IT does.
INSERT INTO change
SELECT principal, control,
       CASE WHEN a.rank IS NULL THEN 'GONE' WHEN b.rank IS NULL THEN 'NEW' ELSE 'STILL THERE' END,
       coalesce(a.number, b.number), coalesce(a.rank, b.rank), coalesce(a.name, b.name), coalesce(a.text, b.text),
       coalesce(a.no_fix, b.no_fix),
       principal NOT IN (SELECT arn FROM main.iam_user UNION ALL SELECT arn FROM main.iam_role)
  FROM was.problem b FULL JOIN main.problem a USING (principal, control)
