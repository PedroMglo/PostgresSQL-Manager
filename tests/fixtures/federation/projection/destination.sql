BEGIN;
CREATE SCHEMA refs;
CREATE TABLE refs.checkpoint (
    interface text PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision >= 0)
);
INSERT INTO refs.checkpoint VALUES ('core-v1', 0), ('telemetry-v1', 0);
CREATE TABLE refs.assets (
    id integer PRIMARY KEY,
    source_revision bigint NOT NULL,
    retired boolean NOT NULL
);
CREATE TABLE refs.observations (
    id integer PRIMARY KEY,
    asset_id integer NOT NULL REFERENCES refs.assets (id),
    observed_on date NOT NULL,
    quantity integer NOT NULL,
    source_revision bigint NOT NULL,
    withdrawn boolean NOT NULL
);
COMMIT;
