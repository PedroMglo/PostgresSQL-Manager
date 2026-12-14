BEGIN;
CREATE TABLE fixture.partial (id int);
SELECT nonexistent_fixture_function();
COMMIT;
