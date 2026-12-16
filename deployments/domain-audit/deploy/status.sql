BEGIN;

CREATE VIEW audit.v_source_status AS
WITH latest AS (
    SELECT DISTINCT ON (source_id) source_id, checked_at, state, error_code
    FROM audit.source_check
    ORDER BY source_id, checked_at DESC, id DESC
)
SELECT b.environment, latest.source_id, latest.checked_at AS last_checked_at,
       latest.state, latest.error_code, changes.last_changed_at, successes.last_success_at
FROM latest
CROSS JOIN audit.environment_binding b
LEFT JOIN LATERAL (
    SELECT max(checked_at) AS last_changed_at FROM audit.source_check s
    WHERE s.source_id = latest.source_id AND s.state = 'changed'
) changes ON true
LEFT JOIN LATERAL (
    SELECT max(checked_at) AS last_success_at FROM audit.source_check s
    WHERE s.source_id = latest.source_id AND s.state IN ('changed', 'no_change', 'no_data')
) successes ON true;

CREATE VIEW audit.v_product_publications AS
SELECT b.environment, p.product_id, p.product_version, p.dataset_id, p.state, p.recorded_at,
       p.committed_at, p.published_at, p.coverage, p.asset_id, p.error_code
FROM audit.product_publication p
CROSS JOIN audit.environment_binding b;

REVOKE ALL ON audit.v_source_status, audit.v_product_publications FROM PUBLIC;

COMMIT;
