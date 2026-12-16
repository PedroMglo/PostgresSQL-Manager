BEGIN;
SELECT environment FROM audit.environment_binding LIMIT 0;
SELECT environment, run_ref_sha256, bundle_sha FROM audit.execution LIMIT 0;
SELECT state, revision_sha256, watermark_sha256 FROM audit.source_check LIMIT 0;
SELECT operation_id, committed_at, affected FROM audit.dataset_load LIMIT 0;
SELECT load_id, partition_id, coverage, affected FROM audit.partition_load LIMIT 0;
SELECT dataset_id, check_id, result FROM audit.quality_result LIMIT 0;
SELECT product_id, validation_id, published_at, asset_id FROM audit.product_publication LIMIT 0;
ROLLBACK;
