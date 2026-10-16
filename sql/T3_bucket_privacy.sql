-- T3: no public storage buckets. Expect ZERO rows.
SELECT id FROM storage.buckets WHERE public = true;
