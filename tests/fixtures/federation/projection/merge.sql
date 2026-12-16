BEGIN;
CREATE TEMP TABLE asset_batch (
    revision bigint PRIMARY KEY, entity_id integer NOT NULL, parent_id integer,
    observed_on date NOT NULL, quantity integer NOT NULL, tombstone boolean NOT NULL
) ON COMMIT DROP;
CREATE TEMP TABLE observation_batch (LIKE asset_batch INCLUDING ALL) ON COMMIT DROP;
\copy asset_batch FROM '/scratch/assets.csv' WITH (FORMAT csv)
\copy observation_batch FROM '/scratch/observations.csv' WITH (FORMAT csv)

-- Lock both cursors in a stable order and compare against the extraction bounds.
SELECT revision FROM refs.checkpoint WHERE interface = 'core-v1' FOR UPDATE \gset asset_
SELECT revision FROM refs.checkpoint WHERE interface = 'telemetry-v1' FOR UPDATE \gset observation_
SELECT (:asset_revision = :asset_from AND :observation_revision = :observation_from
    AND (SELECT count(*) FROM asset_batch) = :asset_to - :asset_from
    AND (SELECT count(*) FROM observation_batch) = :observation_to - :observation_from
    AND NOT EXISTS (SELECT FROM asset_batch WHERE revision <= :asset_from OR revision > :asset_to)
    AND NOT EXISTS (SELECT FROM observation_batch WHERE revision <= :observation_from OR revision > :observation_to)
    ) AS valid \gset
\if :valid
\else
DO $$ BEGIN RAISE EXCEPTION 'incomplete or stale publication range'; END $$;
\endif

-- Keep stable dimension identities and previous observation references after retirement.
INSERT INTO refs.assets (id, source_revision, retired)
SELECT DISTINCT ON (entity_id) entity_id, revision, tombstone
FROM asset_batch ORDER BY entity_id, revision DESC
ON CONFLICT (id) DO UPDATE SET source_revision = excluded.source_revision, retired = excluded.retired
WHERE excluded.source_revision > assets.source_revision;

INSERT INTO refs.observations (id, asset_id, observed_on, quantity, source_revision, withdrawn)
SELECT DISTINCT ON (entity_id) entity_id, parent_id, observed_on, quantity, revision, tombstone
FROM observation_batch ORDER BY entity_id, revision DESC
ON CONFLICT (id) DO UPDATE SET asset_id = excluded.asset_id, observed_on = excluded.observed_on,
    quantity = excluded.quantity, source_revision = excluded.source_revision, withdrawn = excluded.withdrawn
WHERE excluded.source_revision > observations.source_revision;

UPDATE refs.checkpoint SET revision = :asset_to WHERE interface = 'core-v1';
UPDATE refs.checkpoint SET revision = :observation_to WHERE interface = 'telemetry-v1';
COMMIT;
