BEGIN;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA raw;
CREATE SCHEMA published AUTHORIZATION publisher;
CREATE TABLE raw.events (
    id integer PRIMARY KEY,
    quantity integer NOT NULL,
    publishable boolean NOT NULL,
    private_note text NOT NULL
);
INSERT INTO raw.events
SELECT id, id * :scale, id % 2 = 0, 'synthetic restricted field'
FROM generate_series(1, 1000) AS id;

ALTER TABLE raw.events ENABLE ROW LEVEL SECURITY;
CREATE POLICY allow_published_events ON raw.events
    FOR SELECT TO publisher USING (publishable);
GRANT USAGE ON SCHEMA raw TO publisher;
GRANT SELECT ON raw.events TO publisher;
SET LOCAL ROLE publisher;
CREATE VIEW published.events_v1 WITH (security_barrier = true) AS
SELECT id, quantity FROM raw.events;
RESET ROLE;
GRANT USAGE ON SCHEMA published TO :"reader";
GRANT SELECT ON published.events_v1 TO :"reader";
COMMIT;
