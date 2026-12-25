-- "Last seen" without rewriting an index on every request. Indexing last_seen_at made every
-- recorded activity update all of the table's indexes. Sessions now also keep the time rounded
-- down to 15-minute steps (counted from created_at, so sessions don't all step at once): it is
-- what the cleanup finds candidates by, and it changes about once in 15 minutes per active session.
-- The exact last_seen_at still decides whether a session is idle.
--
-- Works with the previous release: its servers don't write the column, and its default, now(), is
-- never later than the session's exact last activity, which is all the cleanup relies on.
ALTER TABLE sessions ADD COLUMN last_seen_bucket timestamptz NOT NULL DEFAULT now();

UPDATE sessions SET last_seen_bucket = date_bin('15 minutes', last_seen_at, created_at);
