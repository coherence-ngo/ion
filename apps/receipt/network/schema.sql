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
CREATE TABLE IF NOT EXISTS ask_updates (
  id TEXT PRIMARY KEY,
  ask TEXT NOT NULL REFERENCES asks(id),
  author TEXT NOT NULL,
  note TEXT NOT NULL,
  signed_event TEXT NOT NULL,
  source TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','published','hidden')),
  submitted_at INTEGER NOT NULL DEFAULT (unixepoch()),
  published_at INTEGER
);
CREATE INDEX IF NOT EXISTS updates_history ON ask_updates(ask,status,published_at,id);
CREATE INDEX IF NOT EXISTS updates_queue ON ask_updates(status,author);
