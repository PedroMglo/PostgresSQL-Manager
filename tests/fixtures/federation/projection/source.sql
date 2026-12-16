BEGIN;
CREATE TABLE raw.revisions (
    revision bigint PRIMARY KEY,
    entity_id integer NOT NULL,
    parent_id integer,
    observed_on date NOT NULL,
    quantity integer NOT NULL,
    tombstone boolean NOT NULL
);
GRANT SELECT ON raw.revisions TO publisher;
SET LOCAL ROLE publisher;
CREATE VIEW published.revisions_v1 AS
SELECT revision, entity_id, parent_id, observed_on, quantity, tombstone
FROM raw.revisions;
RESET ROLE;
GRANT SELECT ON published.revisions_v1 TO :"reader";
COMMIT;
