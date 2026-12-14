BEGIN;
ALTER TABLE fixture.items DROP CONSTRAINT item_nonempty;
DROP INDEX fixture.item_labels_idx;
DROP TRIGGER item_label ON fixture.items;
DROP PROCEDURE fixture.add_item(bigint, text);
DROP FUNCTION fixture.check_item();
DROP VIEW fixture.item_labels;
COMMIT;
