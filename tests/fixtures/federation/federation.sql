\getenv core_password FIXTURE_CORE_PASSWORD
\getenv telemetry_password FIXTURE_TELEMETRY_PASSWORD

BEGIN;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE EXTENSION postgres_fdw;
REVOKE USAGE ON FOREIGN DATA WRAPPER postgres_fdw FROM PUBLIC;

CREATE SERVER core_source FOREIGN DATA WRAPPER postgres_fdw OPTIONS (
    host '127.0.0.1', dbname 'core', sslmode 'verify-full',
    sslrootcert '/scratch/server.crt', connect_timeout '2',
    updatable 'false', truncatable 'false'
);
CREATE SERVER telemetry_source FOREIGN DATA WRAPPER postgres_fdw OPTIONS (
    host '127.0.0.1', dbname 'telemetry', sslmode 'verify-full',
    sslrootcert '/scratch/server.crt', connect_timeout '2',
    updatable 'false', truncatable 'false'
);
GRANT USAGE ON FOREIGN SERVER core_source, telemetry_source TO federation_owner;
CREATE USER MAPPING FOR federation_owner SERVER core_source
    OPTIONS (user :'core_reader', password :'core_password');
CREATE USER MAPPING FOR federation_owner SERVER telemetry_source
    OPTIONS (user :'telemetry_reader', password :'telemetry_password');

CREATE SCHEMA core_dp AUTHORIZATION federation_owner;
CREATE SCHEMA telemetry_dp AUTHORIZATION federation_owner;
CREATE SCHEMA api AUTHORIZATION federation_owner;
SET LOCAL ROLE federation_owner;
CREATE FOREIGN TABLE core_dp.events (id integer, quantity integer)
    SERVER core_source OPTIONS (schema_name 'published', table_name 'events_v1');
CREATE FOREIGN TABLE telemetry_dp.events (id integer, quantity integer)
    SERVER telemetry_source OPTIONS (schema_name 'published', table_name 'events_v1');
CREATE VIEW api.joined_events_v1 AS
SELECT c.id, c.quantity AS core_quantity, t.quantity AS telemetry_quantity
FROM core_dp.events AS c JOIN telemetry_dp.events AS t USING (id);
GRANT USAGE ON SCHEMA api TO consumer;
GRANT SELECT ON api.joined_events_v1 TO consumer;
COMMIT;
