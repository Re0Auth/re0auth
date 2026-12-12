CREATE INDEX IF NOT EXISTS idx_audit_action_id
    ON audit_logs (action, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_actor_id
    ON audit_logs (actor_user_id, id DESC);
