BEGIN;
LOCK TABLE audit.environment_binding, audit.execution, audit.source_check, audit.dataset_load,
    audit.partition_load, audit.quality_result, audit.product_publication IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT FROM audit.environment_binding) OR EXISTS (SELECT FROM audit.execution) THEN
        RAISE EXCEPTION 'Preserve the operational binding and audit history under a reviewed recovery plan';
    END IF;
END
$$;
DROP TABLE audit.product_publication, audit.quality_result, audit.partition_load, audit.dataset_load,
    audit.source_check, audit.execution, audit.environment_binding;
DROP TYPE audit.error_code;
DROP DOMAIN audit.coverage_fraction, audit.row_count, audit.digest, audit.identifier;
COMMIT;
