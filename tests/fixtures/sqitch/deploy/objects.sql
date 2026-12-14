BEGIN;
CREATE VIEW fixture.item_labels AS SELECT label FROM fixture.items;
CREATE FUNCTION fixture.check_item() RETURNS trigger LANGUAGE plpgsql
AS $$ BEGIN NEW.label := btrim(NEW.label); RETURN NEW; END $$;
CREATE PROCEDURE fixture.add_item(i bigint, t text) LANGUAGE SQL
AS $$ INSERT INTO fixture.items VALUES (i, t); $$;
CREATE TRIGGER item_label BEFORE INSERT ON fixture.items
FOR EACH ROW EXECUTE FUNCTION fixture.check_item();
CREATE INDEX item_labels_idx ON fixture.items (label);
ALTER TABLE fixture.items ADD CONSTRAINT item_nonempty CHECK (label <> '');
COMMIT;
