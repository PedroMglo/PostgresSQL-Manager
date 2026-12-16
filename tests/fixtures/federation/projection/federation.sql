BEGIN;
SET LOCAL ROLE federation_owner;
CREATE FOREIGN TABLE core_dp.revisions (
    revision bigint, entity_id integer, parent_id integer,
    observed_on date, quantity integer, tombstone boolean
) SERVER core_source OPTIONS (schema_name 'published', table_name 'revisions_v1');
CREATE FOREIGN TABLE telemetry_dp.revisions (
    revision bigint, entity_id integer, parent_id integer,
    observed_on date, quantity integer, tombstone boolean
) SERVER telemetry_source OPTIONS (schema_name 'published', table_name 'revisions_v1');
CREATE VIEW api.core_revisions_v1 AS
SELECT revision, entity_id, parent_id, observed_on, quantity, tombstone FROM core_dp.revisions;
CREATE VIEW api.telemetry_revisions_v1 AS
SELECT revision, entity_id, parent_id, observed_on, quantity, tombstone FROM telemetry_dp.revisions;
GRANT SELECT ON api.core_revisions_v1, api.telemetry_revisions_v1 TO consumer;
COMMIT;
