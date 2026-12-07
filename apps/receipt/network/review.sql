-- Apply once alongside schema.sql. Applying again preserves existing listings and decisions.
CREATE TABLE IF NOT EXISTS receipt_review_decisions (
  signature TEXT PRIMARY KEY,
  reviewer TEXT NOT NULL,
  public_key TEXT NOT NULL,
  network TEXT NOT NULL,
  issued_at INTEGER NOT NULL,
  action TEXT NOT NULL CHECK(action IN ('publish','publish-update','hide','hide-update')),
  target TEXT NOT NULL,
  received_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS receipt_review_target ON receipt_review_decisions(action,target);

-- Keep pre-upgrade operator commands from accidentally publishing an unreviewed request.
CREATE TRIGGER IF NOT EXISTS receipt_require_ask_approval BEFORE UPDATE OF status ON asks
WHEN OLD.status!='published' AND NEW.status='published' AND
 (OLD.status!='pending' OR NOT EXISTS(SELECT 1 FROM receipt_review_decisions WHERE action='publish' AND target=NEW.id))
BEGIN SELECT RAISE(ABORT,'The enrolled reviewer must sign this request.'); END;
CREATE TRIGGER IF NOT EXISTS receipt_require_update_approval BEFORE UPDATE OF status ON ask_updates
WHEN OLD.status!='published' AND NEW.status='published' AND
 (OLD.status!='pending' OR NOT EXISTS(SELECT 1 FROM receipt_review_decisions WHERE action='publish-update' AND target=NEW.id))
BEGIN SELECT RAISE(ABORT,'The enrolled reviewer must sign this update.'); END;

-- The receipt and the visibility change commit together.
CREATE TRIGGER IF NOT EXISTS apply_receipt_review AFTER INSERT ON receipt_review_decisions
BEGIN
  UPDATE asks SET status='published',published_at=NEW.received_at
    WHERE NEW.action='publish' AND id=NEW.target AND status='pending';
  UPDATE ask_updates SET status='published',published_at=NEW.received_at
    WHERE NEW.action='publish-update' AND id=NEW.target AND status='pending'
      AND EXISTS(SELECT 1 FROM asks a WHERE a.id=ask_updates.ask AND a.author=ask_updates.author AND a.status='published');
  UPDATE asks SET status='hidden' WHERE NEW.action='hide' AND id=NEW.target;
  UPDATE ask_updates SET status='hidden' WHERE NEW.action='hide-update' AND id=NEW.target;
END;
