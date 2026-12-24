-- Posture trends over a directory of `stave apply --format json` outputs.
-- run.sh defines the `assessments` view (one row per assessment file).

-- eval_time is UTC: stop DuckDB from shifting days into the local zone.
SET TimeZone = 'UTC';

-- 1. Daily posture: violations by severity.
SELECT CAST(run.eval_time AS DATE) AS day,
       status,
       len(findings) AS violations,
       len(list_filter(findings, lambda f: f.control_severity = 'critical')) AS critical,
       len(list_filter(findings, lambda f: f.control_severity = 'high'))     AS high,
       len(list_filter(findings, lambda f: f.control_severity = 'medium'))   AS medium,
       len(list_filter(findings, lambda f: f.control_severity = 'low'))      AS low
FROM assessments
ORDER BY day;

-- 2. Churn: findings opened and closed since the previous run.
WITH days AS (
    SELECT CAST(run.eval_time AS DATE) AS day,
           lag(CAST(run.eval_time AS DATE)) OVER (ORDER BY run.eval_time) AS prev
    FROM assessments
), keys AS (
    SELECT DISTINCT CAST(run.eval_time AS DATE) AS day, f.control_id, f.asset_id
    FROM assessments, unnest(findings) AS t(f)
)
SELECT d.day,
       (SELECT count(*) FROM keys k WHERE k.day = d.day
          AND NOT EXISTS (SELECT 1 FROM keys p WHERE p.day = d.prev
                          AND p.control_id = k.control_id AND p.asset_id = k.asset_id)) AS opened,
       (SELECT count(*) FROM keys p WHERE p.day = d.prev
          AND NOT EXISTS (SELECT 1 FROM keys k WHERE k.day = d.day
                          AND k.control_id = p.control_id AND k.asset_id = p.asset_id)) AS closed
FROM days d
WHERE d.prev IS NOT NULL
ORDER BY d.day;

-- 3. Linear forecast: violations expected 30 days after the last run.
SELECT CAST(max(CAST(run.eval_time AS DATE)) + INTERVAL 30 DAY AS DATE) AS forecast_day,
       round(regr_intercept(len(findings), epoch(CAST(run.eval_time AS TIMESTAMP)))
           + regr_slope(len(findings), epoch(CAST(run.eval_time AS TIMESTAMP)))
             * epoch(max(CAST(run.eval_time AS TIMESTAMP)) + INTERVAL 30 DAY), 1) AS violations
FROM assessments;

-- 4. Persistent findings: open in every run.
SELECT f.control_id, f.asset_id, f.control_severity, count(*) AS runs
FROM assessments, unnest(findings) AS t(f)
GROUP BY ALL
HAVING count(*) = (SELECT count(*) FROM assessments)
ORDER BY f.control_severity, f.control_id, f.asset_id;
