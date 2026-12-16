BEGIN;
LOCK TABLE audit.inventory_scope IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT FROM audit.inventory_scope) THEN
        RAISE EXCEPTION 'Preserve the audited inventory bindings under a reviewed recovery plan';
    END IF;
END
$$;
DROP VIEW audit.v_storage_usage, audit.v_index_statistics, audit.v_partition_statistics,
    audit.v_table_statistics, audit.v_constraints, audit.v_column_inventory, audit.v_table_inventory;
DROP TABLE audit.inventory_scope;
COMMIT;
