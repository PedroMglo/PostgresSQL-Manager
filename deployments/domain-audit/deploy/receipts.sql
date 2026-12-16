BEGIN;

CREATE DOMAIN audit.identifier AS text
    CHECK (VALUE COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$');
CREATE DOMAIN audit.digest AS text CHECK (VALUE COLLATE "C" ~ '^[0-9a-f]{64}$');
CREATE DOMAIN audit.row_count AS bigint CHECK (VALUE >= 0);
CREATE DOMAIN audit.coverage_fraction AS numeric CHECK (VALUE BETWEEN 0 AND 1);
CREATE TYPE audit.error_code AS ENUM (
    'source_unreachable', 'source_forbidden', 'invalid_data', 'conflict', 'timeout',
    'dependency_unavailable', 'quality_failed', 'processing_failed', 'publication_failed'
);

-- Only the Manager binds the pre-provisioned schema to its physical environment.
CREATE TABLE audit.environment_binding (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    environment text NOT NULL UNIQUE CHECK (environment IN ('dev', 'prd'))
);

CREATE TABLE audit.execution (
    id uuid PRIMARY KEY,
    environment text NOT NULL REFERENCES audit.environment_binding (environment),
    project_id audit.identifier NOT NULL,
    dag_id audit.identifier NOT NULL,
    run_ref_sha256 audit.digest NOT NULL,
    task_id audit.identifier NOT NULL,
    map_index integer NOT NULL CHECK (map_index >= -1),
    attempt integer NOT NULL CHECK (attempt > 0),
    bundle_sha text NOT NULL CHECK (bundle_sha COLLATE "C" ~ '^[0-9a-f]{40}$'),
    lineage_run_id uuid,
    started_at timestamptz NOT NULL,
    UNIQUE (project_id, dag_id, run_ref_sha256, task_id, map_index, attempt)
);

CREATE TABLE audit.source_check (
    id uuid PRIMARY KEY,
    execution_id uuid NOT NULL REFERENCES audit.execution,
    source_id audit.identifier NOT NULL,
    checked_at timestamptz NOT NULL,
    state text NOT NULL CHECK (state IN ('changed', 'no_change', 'no_data', 'inaccessible', 'failed', 'skipped')),
    revision_sha256 audit.digest,
    watermark_sha256 audit.digest,
    error_code audit.error_code,
    CHECK ((state IN ('inaccessible', 'failed')) = (error_code IS NOT NULL)),
    UNIQUE (execution_id, source_id)
);
CREATE INDEX source_check_latest_idx ON audit.source_check (source_id, checked_at DESC, id);
CREATE INDEX source_check_changed_idx ON audit.source_check (source_id, checked_at DESC)
    WHERE state = 'changed';
CREATE INDEX source_check_success_idx ON audit.source_check (source_id, checked_at DESC)
    WHERE state IN ('changed', 'no_change', 'no_data');

CREATE TABLE audit.dataset_load (
    id uuid PRIMARY KEY,
    operation_id uuid NOT NULL,
    execution_id uuid NOT NULL REFERENCES audit.execution,
    dataset_id audit.identifier NOT NULL,
    source_check_id uuid REFERENCES audit.source_check,
    supersedes_id uuid,
    recorded_at timestamptz NOT NULL,
    committed_at timestamptz,
    state text NOT NULL CHECK (state IN ('committed', 'failed', 'no_op')),
    input_sha256 audit.digest,
    watermark_sha256 audit.digest,
    received audit.row_count,
    inserted audit.row_count,
    updated audit.row_count,
    deleted audit.row_count,
    rejected audit.row_count,
    duplicate audit.row_count,
    affected audit.row_count,
    error_code audit.error_code,
    UNIQUE (id, dataset_id, state),
    UNIQUE (id, state),
    UNIQUE (execution_id, operation_id),
    FOREIGN KEY (supersedes_id, dataset_id, state) REFERENCES audit.dataset_load (id, dataset_id, state),
    CHECK (supersedes_id IS NULL OR (state = 'committed' AND supersedes_id <> id)),
    CHECK ((state = 'committed') = (committed_at IS NOT NULL)),
    CHECK (committed_at IS NULL OR committed_at <= recorded_at),
    CHECK ((state = 'failed') = (error_code IS NOT NULL)),
    CHECK (state = 'committed' OR num_nonnulls(inserted, updated, deleted, affected) = 0)
);
CREATE UNIQUE INDEX dataset_load_committed_idx ON audit.dataset_load (operation_id)
    WHERE state = 'committed';
CREATE INDEX dataset_load_latest_idx ON audit.dataset_load (dataset_id, recorded_at DESC, id);

CREATE TABLE audit.partition_load (
    load_id uuid NOT NULL,
    load_state text GENERATED ALWAYS AS ('committed'::text) STORED,
    partition_id audit.identifier NOT NULL,
    kind text NOT NULL CHECK (kind IN ('physical', 'logical_window')),
    window_from timestamptz,
    window_to timestamptz,
    coverage audit.coverage_fraction,
    received audit.row_count,
    inserted audit.row_count,
    updated audit.row_count,
    deleted audit.row_count,
    rejected audit.row_count,
    duplicate audit.row_count,
    affected audit.row_count,
    PRIMARY KEY (load_id, partition_id),
    FOREIGN KEY (load_id, load_state) REFERENCES audit.dataset_load (id, state),
    CHECK ((window_from IS NULL AND window_to IS NULL AND kind = 'physical')
           OR (window_from IS NOT NULL AND window_to IS NOT NULL AND window_to > window_from))
);

CREATE TABLE audit.quality_result (
    id uuid PRIMARY KEY,
    execution_id uuid NOT NULL REFERENCES audit.execution,
    dataset_id audit.identifier NOT NULL,
    check_id audit.identifier NOT NULL,
    rule_version audit.identifier NOT NULL,
    partition_id audit.identifier,
    checked_at timestamptz NOT NULL,
    result text NOT NULL CHECK (result IN ('pass', 'fail', 'blocked', 'not_applicable')),
    expected numeric,
    observed numeric,
    artifact_sha256 audit.digest,
    validated_input_sha256 audit.digest,
    validated_transformation_sha256 audit.digest,
    UNIQUE (id, dataset_id, result, validated_input_sha256, validated_transformation_sha256),
    CHECK ((validated_input_sha256 IS NULL) = (validated_transformation_sha256 IS NULL)),
    CHECK (expected NOT IN ('NaN'::numeric, 'Infinity'::numeric, '-Infinity'::numeric)),
    CHECK (observed NOT IN ('NaN'::numeric, 'Infinity'::numeric, '-Infinity'::numeric)),
    UNIQUE NULLS NOT DISTINCT (execution_id, dataset_id, check_id, rule_version, partition_id)
);
CREATE INDEX quality_result_latest_idx ON audit.quality_result (dataset_id, checked_at DESC, id);

CREATE TABLE audit.product_publication (
    id uuid PRIMARY KEY,
    execution_id uuid NOT NULL REFERENCES audit.execution,
    product_id audit.identifier NOT NULL,
    product_version audit.identifier NOT NULL,
    dataset_id audit.identifier NOT NULL,
    input_sha256 audit.digest,
    transformation_sha256 audit.digest NOT NULL,
    validation_id uuid,
    validation_result text GENERATED ALWAYS AS (
        CASE WHEN state = 'published' THEN 'pass'::text END
    ) STORED,
    recorded_at timestamptz NOT NULL,
    committed_at timestamptz,
    published_at timestamptz,
    state text NOT NULL CHECK (state IN ('published', 'failed', 'no_op')),
    watermark_sha256 audit.digest,
    coverage audit.coverage_fraction,
    asset_id audit.identifier,
    error_code audit.error_code,
    UNIQUE (execution_id, product_id, product_version, dataset_id),
    FOREIGN KEY (validation_id, dataset_id, validation_result, input_sha256, transformation_sha256)
        REFERENCES audit.quality_result (id, dataset_id, result,
                                         validated_input_sha256, validated_transformation_sha256),
    CHECK ((state = 'published') = (published_at IS NOT NULL)),
    CHECK (state <> 'published' OR (committed_at IS NOT NULL
           AND validation_id IS NOT NULL AND input_sha256 IS NOT NULL AND asset_id IS NOT NULL)),
    CHECK (state = 'published' OR (asset_id IS NULL AND committed_at IS NULL AND validation_id IS NULL)),
    CHECK (published_at IS NULL OR (committed_at <= published_at AND published_at <= recorded_at)),
    CHECK ((state = 'failed') = (error_code IS NOT NULL))
);
CREATE UNIQUE INDEX product_publication_validated_idx ON audit.product_publication (
    product_id, product_version, dataset_id, input_sha256, transformation_sha256
) WHERE state = 'published';
CREATE INDEX product_publication_latest_idx ON audit.product_publication (
    product_id, dataset_id, published_at DESC, id
) WHERE state = 'published';

REVOKE ALL ON audit.environment_binding, audit.execution, audit.source_check,
    audit.dataset_load, audit.partition_load, audit.quality_result, audit.product_publication FROM PUBLIC;

COMMIT;
