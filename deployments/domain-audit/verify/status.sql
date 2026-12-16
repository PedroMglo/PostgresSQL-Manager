BEGIN;
SELECT environment, source_id, last_checked_at, last_changed_at, last_success_at FROM audit.v_source_status LIMIT 0;
SELECT environment, product_id, dataset_id, state, published_at FROM audit.v_product_publications LIMIT 0;
ROLLBACK;
