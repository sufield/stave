-- What changed between two runs: was is the database of the first run, now
-- of the second. One row per finding or chain in either, then the verdict.
WITH
before AS (SELECT instance, control AS name, 0 AS is_chain FROM was.findings JOIN was.checked USING (control)
           UNION ALL SELECT instance, chain, 1 FROM was.chains),
after AS (SELECT instance, control AS name, 0 AS is_chain FROM now.findings JOIN now.checked USING (control)
          UNION ALL SELECT instance, chain, 1 FROM now.chains),
change AS (
  SELECT coalesce(a.instance, b.instance) AS instance, coalesce(a.name, b.name) AS name,
         CASE WHEN a.name IS NULL THEN 'GONE' WHEN b.name IS NULL THEN 'NEW' ELSE 'STILL THERE' END AS status
    FROM before b FULL JOIN after a ON a.instance = b.instance AND a.name = b.name
)
SELECT line FROM (
  SELECT 0 AS n, char(10) || 'What changed' || char(10) || printf('  %d instances collected this time', count(*)) AS line FROM now.ec2_instance
  UNION ALL
  SELECT 1, printf('  %-11s  %s  %s%s', c.status, c.instance, c.name,
           CASE WHEN c.status = 'GONE' AND NOT EXISTS (SELECT 1 FROM now.ec2_instance i WHERE i.arn = c.instance
                                                          AND i.state NOT IN ('terminated', 'shutting-down'))
                THEN ': the instance no longer exists'
                WHEN c.status <> 'GONE' -- why it stays, when there is no command for it
                THEN coalesce((SELECT ': ' || f.no_fix FROM now.fixes f
                               WHERE f.instance = c.instance AND f.control = c.name AND f.no_fix <> ''), '')
                ELSE '' END)
    FROM change c
  UNION ALL
  SELECT 2, char(10) || CASE
           WHEN EXISTS (SELECT 1 FROM after WHERE is_chain) THEN 'The attack chain is still there.'
           WHEN EXISTS (SELECT 1 FROM before WHERE is_chain) THEN 'The attack chain is gone. This is about that chain only, not the rest of the account.'
           ELSE 'There was no attack chain in either run.' END)
ORDER BY n, line
