BEGIN;

CREATE FUNCTION pg_temp.expect_state(statement text, expected text) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
    EXECUTE statement;
    RAISE EXCEPTION 'Expected SQLSTATE %', expected;
EXCEPTION WHEN OTHERS THEN
    IF SQLSTATE <> expected THEN RAISE; END IF;
END
$$;

CREATE FUNCTION pg_temp.publish(quality uuid, input text) RETURNS void
LANGUAGE sql AS $$
    INSERT INTO audit.product_publication
        (id, execution_id, product_id, product_version, dataset_id, input_sha256, transformation_sha256,
         validation_id, recorded_at, committed_at, published_at, state, asset_id)
    VALUES
        ('00000000-0000-0000-0000-000000000040', '00000000-0000-0000-0000-000000000004',
         'example.inventory', '1.0.0', 'example.items', input, repeat('4',64), quality,
         '2026-01-01T10:00:03Z', '2026-01-01T10:00:01Z', '2026-01-01T10:00:03Z',
         'published', 'example.inventory.published');
$$;

CREATE SCHEMA published;
CREATE SCHEMA restricted;
CREATE TABLE published.items (id integer PRIMARY KEY, category integer NOT NULL) PARTITION BY RANGE (id);
CREATE TABLE published.items_early PARTITION OF published.items FOR VALUES FROM (0) TO (10);
CREATE TABLE published.items_late PARTITION OF published.items FOR VALUES FROM (10) TO (20);
CREATE TABLE restricted.secret (id integer PRIMARY KEY);
INSERT INTO published.items VALUES (1, 1), (12, 1);
ANALYZE published.items;
ANALYZE published.items_early;

CREATE ROLE audit_fixture_writer;
CREATE ROLE audit_fixture_reader;
CREATE ROLE audit_fixture_status;
GRANT USAGE ON SCHEMA audit TO audit_fixture_writer, audit_fixture_reader, audit_fixture_status;
GRANT INSERT ON audit.execution, audit.source_check, audit.dataset_load, audit.partition_load,
    audit.quality_result, audit.product_publication TO audit_fixture_writer;
GRANT SELECT ON audit.v_table_inventory, audit.v_column_inventory, audit.v_constraints,
    audit.v_table_statistics, audit.v_partition_statistics, audit.v_index_statistics,
    audit.v_storage_usage TO audit_fixture_reader;
GRANT SELECT ON audit.v_product_publications, audit.v_source_status TO audit_fixture_status;
GRANT USAGE ON SCHEMA published TO audit_fixture_reader;
GRANT SELECT ON published.items, published.items_early TO audit_fixture_reader;
GRANT USAGE ON SCHEMA published TO audit_fixture_writer;
GRANT INSERT ON published.items TO audit_fixture_writer;
GRANT SELECT (id), UPDATE (category) ON published.items TO audit_fixture_writer;
INSERT INTO audit.inventory_scope VALUES
    ('published', 'items', 'example.items'),
    ('published', 'items_early', 'example.items.early'),
    ('published', 'items_late', 'example.items.late'),
    ('restricted', 'secret', 'restricted.secret');

SET ROLE audit_fixture_writer;

SELECT pg_temp.expect_state($sql$
    INSERT INTO audit.execution VALUES
    ('00000000-0000-0000-0000-000000000001', 'prd', 'example', 'publish', repeat('0',64),
     'extract', -1, 1, repeat('1',40), NULL, '2026-01-01T10:00:00Z')
$sql$, '23503');
INSERT INTO audit.execution VALUES
    ('00000000-0000-0000-0000-000000000001', 'dev', 'example', 'publish', repeat('0',64),
     'extract', -1, 1, repeat('1',40), NULL, '2026-01-01T10:00:00Z'),
    ('00000000-0000-0000-0000-000000000002', 'dev', 'example', 'publish', repeat('0',64),
     'extract', -1, 2, repeat('1',40), NULL, '2026-01-01T10:00:01Z'),
    ('00000000-0000-0000-0000-000000000003', 'dev', 'example', 'publish', repeat('0',64),
     'quality', -1, 1, repeat('1',40), NULL, '2026-01-01T10:00:02Z'),
    ('00000000-0000-0000-0000-000000000004', 'dev', 'example', 'publish', repeat('0',64),
     'asset', -1, 1, repeat('1',40), NULL, '2026-01-01T10:00:03Z'),
    ('00000000-0000-0000-0000-000000000005', 'dev', 'example', 'publish', repeat('2',64),
     'extract', -1, 1, repeat('1',40), NULL, '2026-01-02T10:00:00Z'),
    ('00000000-0000-0000-0000-000000000006', 'dev', 'example', 'publish', repeat('5',64),
     'correct', -1, 1, repeat('1',40), NULL, '2026-01-03T10:00:00Z');

INSERT INTO audit.source_check (id, execution_id, source_id, checked_at, state, revision_sha256, error_code)
VALUES
    ('00000000-0000-0000-0000-000000000010', '00000000-0000-0000-0000-000000000001',
     'inventory', '2026-01-01T10:00:00Z', 'inaccessible', NULL, 'source_unreachable'),
    ('00000000-0000-0000-0000-000000000011', '00000000-0000-0000-0000-000000000002',
     'inventory', '2026-01-01T10:00:01Z', 'changed', repeat('3',64), NULL),
    ('00000000-0000-0000-0000-000000000012', '00000000-0000-0000-0000-000000000005',
     'inventory', '2026-01-02T10:00:00Z', 'no_change', repeat('3',64), NULL);

INSERT INTO audit.dataset_load
    (id, operation_id, execution_id, dataset_id, source_check_id, recorded_at, state, error_code)
VALUES
    ('00000000-0000-0000-0000-000000000020', '00000000-0000-0000-0000-000000000090',
     '00000000-0000-0000-0000-000000000001', 'example.items',
     '00000000-0000-0000-0000-000000000010', '2026-01-01T10:00:00Z', 'failed', 'source_unreachable'),
    ('00000000-0000-0000-0000-000000000021', '00000000-0000-0000-0000-000000000091',
     '00000000-0000-0000-0000-000000000005', 'example.items',
     '00000000-0000-0000-0000-000000000012', '2026-01-02T10:00:00Z', 'no_op', NULL);

SAVEPOINT retry;
INSERT INTO published.items VALUES (5, 1);
INSERT INTO audit.dataset_load (id, operation_id, execution_id, dataset_id, recorded_at, committed_at, state)
VALUES ('00000000-0000-0000-0000-000000000022', '00000000-0000-0000-0000-000000000090',
        '00000000-0000-0000-0000-000000000002', 'example.items',
        '2026-01-01T10:00:01Z', '2026-01-01T10:00:01Z', 'committed');
ROLLBACK TO retry;

INSERT INTO published.items VALUES (6, 1);
INSERT INTO audit.dataset_load
    (id, operation_id, execution_id, dataset_id, recorded_at, committed_at, state, inserted, affected)
VALUES
    ('00000000-0000-0000-0000-000000000023', '00000000-0000-0000-0000-000000000090',
     '00000000-0000-0000-0000-000000000002', 'example.items',
     '2026-01-01T10:00:01Z', '2026-01-01T10:00:01Z', 'committed', NULL, 1)
ON CONFLICT DO NOTHING;

INSERT INTO audit.dataset_load (id, operation_id, execution_id, dataset_id, recorded_at, committed_at, state)
VALUES ('00000000-0000-0000-0000-000000000024', '00000000-0000-0000-0000-000000000090',
        '00000000-0000-0000-0000-000000000003', 'example.items',
        '2026-01-01T10:00:02Z', '2026-01-01T10:00:02Z', 'committed')
ON CONFLICT DO NOTHING;

UPDATE published.items SET category = 2 WHERE id = 6;
INSERT INTO audit.dataset_load
    (id, operation_id, execution_id, dataset_id, supersedes_id, recorded_at, committed_at, state, updated)
VALUES
    ('00000000-0000-0000-0000-000000000025', '00000000-0000-0000-0000-000000000092',
     '00000000-0000-0000-0000-000000000006', 'example.items',
     '00000000-0000-0000-0000-000000000023', '2026-01-03T10:00:00Z', '2026-01-03T10:00:00Z',
     'committed', 1);
SELECT pg_temp.expect_state($sql$
    INSERT INTO audit.dataset_load
        (id, operation_id, execution_id, dataset_id, supersedes_id, recorded_at, committed_at, state)
    VALUES ('00000000-0000-0000-0000-000000000028', '00000000-0000-0000-0000-000000000094',
            '00000000-0000-0000-0000-000000000006', 'unrelated.dataset',
            '00000000-0000-0000-0000-000000000023', '2026-01-03T10:00:00Z',
            '2026-01-03T10:00:00Z', 'committed')
$sql$, '23503');

INSERT INTO audit.partition_load (load_id, partition_id, kind, window_from, window_to, affected)
VALUES
    ('00000000-0000-0000-0000-000000000023', 'items_early', 'physical', NULL, NULL, 0),
    ('00000000-0000-0000-0000-000000000023', 'daily', 'logical_window',
     '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 0);
SELECT pg_temp.expect_state($sql$
    INSERT INTO audit.partition_load (load_id, partition_id, kind)
    VALUES ('00000000-0000-0000-0000-000000000021', 'non_committed', 'physical')
$sql$, '23503');

INSERT INTO audit.quality_result
    (id, execution_id, dataset_id, check_id, rule_version, checked_at, result,
     validated_input_sha256, validated_transformation_sha256)
VALUES
    ('00000000-0000-0000-0000-000000000030', '00000000-0000-0000-0000-000000000003',
     'example.items', 'approved_checks', 'v1', '2026-01-01T10:00:02Z', 'fail', repeat('3',64), repeat('4',64)),
    ('00000000-0000-0000-0000-000000000031', '00000000-0000-0000-0000-000000000003',
     'example.items', 'approved_checks', 'v2', '2026-01-01T10:00:02Z', 'pass', repeat('3',64), repeat('4',64));

SELECT pg_temp.expect_state(
    $$ SELECT pg_temp.publish('00000000-0000-0000-0000-000000000030', repeat('3',64)) $$,
    '23503');
SELECT pg_temp.expect_state(
    $$ SELECT pg_temp.publish('00000000-0000-0000-0000-000000000031', repeat('5',64)) $$,
    '23503');
SELECT pg_temp.publish('00000000-0000-0000-0000-000000000031', repeat('3',64));
SELECT pg_temp.expect_state($sql$
    INSERT INTO audit.product_publication
        (id, execution_id, product_id, product_version, dataset_id, transformation_sha256, recorded_at, state, asset_id)
    VALUES ('00000000-0000-0000-0000-000000000041', '00000000-0000-0000-0000-000000000005',
            'example.inventory', '1.0.0', 'example.items', repeat('4',64), '2026-01-02T10:00:00Z',
            'no_op', 'example.inventory.published')
$sql$, '23514');

SELECT pg_temp.expect_state('DELETE FROM audit.execution', '42501');
SELECT pg_temp.expect_state('SELECT * FROM audit.execution', '42501');
SELECT pg_temp.expect_state('UPDATE audit.environment_binding SET environment = ''prd''', '42501');
SELECT pg_temp.expect_state('SELECT * FROM audit.v_product_publications', '42501');
RESET ROLE;

DO $$
BEGIN
    IF (SELECT count(*) FROM audit.dataset_load) <> 4
       OR NOT EXISTS (SELECT FROM audit.dataset_load WHERE state = 'committed' AND affected = 1 AND inserted IS NULL)
       OR EXISTS (SELECT FROM audit.dataset_load WHERE state = 'no_op' AND committed_at IS NOT NULL)
       OR (SELECT count(*) FROM audit.partition_load WHERE affected = 0) <> 2
       OR EXISTS (SELECT FROM published.items WHERE id = 5)
       OR NOT EXISTS (SELECT FROM published.items WHERE id = 6 AND category = 2)
       OR NOT EXISTS (SELECT FROM audit.dataset_load WHERE supersedes_id IS NOT NULL AND updated = 1) THEN
        RAISE EXCEPTION 'Receipt retry or rollback changed the committed state';
    END IF;
END
$$;

SET ROLE audit_fixture_status;
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM audit.v_source_status WHERE state = 'no_change'
                   AND last_checked_at = '2026-01-02T10:00:00Z'
                   AND last_success_at = last_checked_at AND last_changed_at = '2026-01-01T10:00:01Z')
       OR (SELECT count(*) FROM audit.v_product_publications WHERE published_at IS NOT NULL) <> 1 THEN
        RAISE EXCEPTION 'Source status and publication did not preserve their independent times';
    END IF;
END
$$;
SELECT pg_temp.expect_state('SELECT * FROM audit.source_check', '42501');
SELECT pg_temp.expect_state('SELECT * FROM audit.v_table_inventory', '42501');
RESET ROLE;

SET ROLE audit_fixture_reader;
DO $$
DECLARE
    item text;
    plan jsonb;
BEGIN
    IF (SELECT count(*) FROM audit.v_table_inventory) <> 2
       OR (SELECT count(*) FROM audit.v_partition_statistics WHERE is_leaf) <> 1
       OR (SELECT count(*) FROM audit.v_storage_usage WHERE table_bytes IS NOT NULL) <> 1
       OR EXISTS (SELECT FROM audit.v_table_statistics WHERE database_stats_reset IS NULL)
       OR NOT EXISTS (SELECT FROM audit.v_column_inventory WHERE column_name = 'category' AND NOT nullable)
       OR NOT EXISTS (SELECT FROM audit.v_constraints WHERE constraint_type = 'p') THEN
        RAISE EXCEPTION 'Inventory disclosed a restricted table or lost approved metadata';
    END IF;
    FOREACH item IN ARRAY ARRAY[
        'v_table_inventory', 'v_column_inventory', 'v_constraints', 'v_table_statistics',
        'v_partition_statistics', 'v_index_statistics', 'v_storage_usage'
    ] LOOP
        EXECUTE format('EXPLAIN (ANALYZE, FORMAT JSON) SELECT * FROM audit.%I', item) INTO plan;
        IF jsonb_path_exists(plan, '$.**."Relation Name" ? (@ == "items" || @ == "items_early" || @ == "items_late")') THEN
            RAISE EXCEPTION 'Query scanned a business relation from %', item;
        END IF;
        RAISE NOTICE 'AUDIT-META timing %: % ms', item, plan->0->>'Execution Time';
    END LOOP;
END
$$;
SELECT pg_temp.expect_state('SELECT * FROM audit.inventory_scope', '42501');
SELECT pg_temp.expect_state('SELECT * FROM audit.v_source_status', '42501');
RESET ROLE;

REVOKE SELECT ON published.items_early FROM audit_fixture_reader;
SET ROLE audit_fixture_reader;
DO $$
BEGIN
    IF EXISTS (SELECT FROM audit.v_partition_statistics) THEN
        RAISE EXCEPTION 'Revoked partition is still visible';
    END IF;
END
$$;
RESET ROLE;

ROLLBACK;
