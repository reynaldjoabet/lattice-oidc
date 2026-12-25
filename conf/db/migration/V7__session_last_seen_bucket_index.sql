-- The cleanup's index moves from last_seen_at to last_seen_bucket (see V6). Built and dropped
-- CONCURRENTLY, so sessions stay writable meanwhile; that can't run inside a transaction (see the
-- .conf file next to this one). The previous release's cleanup still works, only without an index
-- for its idle condition.
CREATE INDEX CONCURRENTLY IF NOT EXISTS sessions_last_seen_bucket ON sessions (last_seen_bucket);

DROP INDEX CONCURRENTLY IF EXISTS sessions_last_seen_at;
