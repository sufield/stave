-- What changed between two runs: was is the database of the first run, main
-- of the second. One row per finding or chain in either.
INSERT INTO change
SELECT coalesce(a.instance, b.instance), coalesce(a.name, b.name), coalesce(a.is_chain, b.is_chain),
       CASE WHEN a.name IS NULL THEN 'GONE' WHEN b.name IS NULL THEN 'NEW' ELSE 'STILL THERE' END,
       coalesce(a.short, b.short), coalesce(a.fixed, b.fixed), coalesce(a.no_fix, b.no_fix)
  FROM was.problem b FULL JOIN main.problem a ON a.instance = b.instance AND a.name = b.name
