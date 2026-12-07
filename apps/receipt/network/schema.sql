CREATE TABLE IF NOT EXISTS asks (
  id TEXT PRIMARY KEY,
  author TEXT NOT NULL,
  name TEXT,
  title TEXT NOT NULL,
  details TEXT NOT NULL,
  contact TEXT NOT NULL,
  cents INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','published','hidden')),
  submitted_at INTEGER NOT NULL DEFAULT (unixepoch()),
  published_at INTEGER
);
CREATE INDEX IF NOT EXISTS asks_listing ON asks(status, published_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS asks_by_author ON asks(author, status);
CREATE INDEX IF NOT EXISTS asks_published_goals ON asks(cents,id) WHERE status='published';
