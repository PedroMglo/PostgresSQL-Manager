BEGIN;
CALL fixture.add_item(-1, ' synthetic ');
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM fixture.item_labels WHERE label = 'synthetic')
     OR to_regclass('fixture.item_labels_idx') IS NULL
     OR NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'item_nonempty'
                   AND conrelid = 'fixture.items'::regclass)
  THEN RAISE EXCEPTION 'missing or incorrect release objects'; END IF;
END $$;
ROLLBACK;
