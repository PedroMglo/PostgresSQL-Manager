BEGIN;

-- Populated by the Manager from reviewed interface bindings.
CREATE TABLE audit.inventory_scope (
    schema_name name NOT NULL,
    table_name name NOT NULL,
    dataset_id audit.identifier NOT NULL,
    PRIMARY KEY (schema_name, table_name),
    CHECK (schema_name::text NOT IN ('audit', 'manager_internal', 'information_schema', 'public')
           AND schema_name::text !~ '^pg_')
);
REVOKE ALL ON audit.inventory_scope FROM PUBLIC;

CREATE VIEW audit.v_table_inventory WITH (security_barrier = true) AS
SELECT s.dataset_id, n.nspname AS schema_name, c.relname AS table_name, c.oid AS relation_oid,
       CASE c.relkind WHEN 'p' THEN 'partitioned_table' ELSE 'table' END AS relation_kind,
       c.relispartition AS is_partition
FROM audit.inventory_scope s
JOIN pg_catalog.pg_namespace n ON n.nspname = s.schema_name
JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = s.table_name
WHERE c.relkind IN ('r', 'p') AND c.relpersistence <> 't'
  AND pg_catalog.has_schema_privilege(n.oid, 'USAGE')
  AND pg_catalog.has_table_privilege(c.oid, 'SELECT');

CREATE VIEW audit.v_column_inventory AS
SELECT t.dataset_id, t.schema_name, t.table_name, a.attnum AS ordinal, a.attname AS column_name,
       CASE WHEN n.nspname = 'pg_catalog' THEN pg_catalog.format_type(a.atttypid, a.atttypmod)
            ELSE 'user_defined' END AS data_type,
       NOT (a.attnotnull OR ty.typnotnull) AS nullable
FROM audit.v_table_inventory t
JOIN pg_catalog.pg_attribute a ON a.attrelid = t.relation_oid
JOIN pg_catalog.pg_type ty ON ty.oid = a.atttypid
JOIN pg_catalog.pg_namespace n ON n.oid = ty.typnamespace
WHERE a.attnum > 0 AND NOT a.attisdropped;

CREATE VIEW audit.v_constraints AS
SELECT t.dataset_id, t.schema_name, t.table_name, c.conname AS constraint_name,
       c.contype AS constraint_type, c.conkey AS column_ordinals, c.convalidated AS validated,
       parent.dataset_id AS referenced_dataset_id
FROM audit.v_table_inventory t
JOIN pg_catalog.pg_constraint c ON c.conrelid = t.relation_oid
LEFT JOIN audit.v_table_inventory parent ON parent.relation_oid = c.confrelid
WHERE c.contype <> 'f' OR parent.relation_oid IS NOT NULL;

CREATE VIEW audit.v_table_statistics AS
SELECT t.dataset_id, t.schema_name, t.table_name, t.relation_oid, t.relation_kind, t.is_partition,
       s.n_live_tup AS estimated_live_rows, s.n_dead_tup AS estimated_dead_rows,
       s.n_tup_ins AS rows_inserted_since_reset, s.n_tup_upd AS rows_updated_since_reset,
       s.n_tup_del AS rows_deleted_since_reset, s.seq_scan AS sequential_scans_since_reset,
       s.last_analyze, s.last_autoanalyze, d.stats_reset AS database_stats_reset,
       pg_catalog.current_setting('track_counts') = 'on' AS stats_enabled,
       pg_catalog.statement_timestamp() AS observed_at
FROM audit.v_table_inventory t
LEFT JOIN pg_catalog.pg_stat_all_tables s ON s.relid = t.relation_oid
LEFT JOIN pg_catalog.pg_stat_database d ON d.datname = pg_catalog.current_database();

CREATE VIEW audit.v_partition_statistics AS
SELECT parent.dataset_id AS parent_dataset_id, parent.schema_name AS parent_schema_name,
       parent.table_name AS parent_table_name, child.dataset_id, child.schema_name, child.table_name,
       child.relation_kind = 'table' AS is_leaf, child.estimated_live_rows, child.estimated_dead_rows,
       child.rows_inserted_since_reset, child.rows_updated_since_reset, child.rows_deleted_since_reset,
       child.database_stats_reset, child.stats_enabled, child.observed_at
FROM pg_catalog.pg_inherits i
JOIN audit.v_table_inventory parent ON parent.relation_oid = i.inhparent
JOIN audit.v_table_statistics child ON child.relation_oid = i.inhrelid
WHERE child.is_partition AND NOT i.inhdetachpending;

CREATE VIEW audit.v_index_statistics AS
SELECT t.dataset_id, t.schema_name, t.table_name, s.indexrelname AS index_name,
       s.idx_scan AS scans_since_reset, s.idx_tup_read AS index_entries_read_since_reset,
       s.idx_tup_fetch AS table_rows_fetched_since_reset,
       d.stats_reset AS database_stats_reset,
       pg_catalog.current_setting('track_counts') = 'on' AS stats_enabled,
       pg_catalog.statement_timestamp() AS observed_at
FROM audit.v_table_inventory t
JOIN pg_catalog.pg_stat_all_indexes s ON s.relid = t.relation_oid
LEFT JOIN pg_catalog.pg_stat_database d ON d.datname = pg_catalog.current_database();

CREATE VIEW audit.v_storage_usage AS
SELECT t.dataset_id, t.schema_name, t.table_name, t.relation_kind, t.is_partition,
       CASE WHEN t.relation_kind = 'table' THEN pg_catalog.pg_table_size(t.relation_oid) END AS table_bytes,
       CASE WHEN t.relation_kind = 'table' THEN pg_catalog.pg_indexes_size(t.relation_oid) END AS index_bytes,
       pg_catalog.statement_timestamp() AS observed_at
FROM audit.v_table_inventory t;

REVOKE ALL ON audit.v_table_inventory, audit.v_column_inventory, audit.v_constraints,
    audit.v_table_statistics, audit.v_partition_statistics, audit.v_index_statistics,
    audit.v_storage_usage FROM PUBLIC;

COMMIT;
