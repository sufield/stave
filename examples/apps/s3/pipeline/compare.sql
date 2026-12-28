-- What changed between two runs: was is the database of the first run, main
-- of the second. One row per finding in either, and per control that is
-- undecided now on a bucket that had a finding.
INSERT INTO change
SELECT bucket, control,
       CASE WHEN a.title IS NOT NULL THEN iif(b.title IS NULL, 'NEW', 'STILL THERE')
            WHEN bucket NOT IN (SELECT arn FROM main.s3_bucket) THEN 'NOT FOUND'
            WHEN (bucket, control) IN (SELECT bucket, control FROM main.unchecked) THEN 'UNDECIDED'
            ELSE 'GONE' END,
       coalesce(a.title, b.title)
  FROM was.findings b FULL JOIN main.findings a USING (bucket, control)
UNION ALL
SELECT bucket, control, 'UNDECIDED', '' FROM main.unchecked
 WHERE bucket IN (SELECT bucket FROM was.findings)
   AND (bucket, control) NOT IN (SELECT bucket, control FROM was.findings)
