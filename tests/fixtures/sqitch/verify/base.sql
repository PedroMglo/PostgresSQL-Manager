DO $$ BEGIN
  IF to_regclass('fixture.items') IS NULL THEN RAISE EXCEPTION 'missing table'; END IF;
END $$;
