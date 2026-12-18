-- Append-only human review of a deterministic Community failure suggestion.
-- Project/environment authority remains with the execution's frozen test plan.
CREATE TABLE IF NOT EXISTS community_failure_reviews (
  id UUID PRIMARY KEY,
  execution_id UUID NOT NULL REFERENCES executions(id) ON DELETE RESTRICT,
  task_id UUID NOT NULL REFERENCES execution_tasks(id) ON DELETE RESTRICT,
  reviewer_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  suggestion_hash VARCHAR(80) NOT NULL,
  outcome VARCHAR(32) NOT NULL,
  evidence_refs JSON NOT NULL,
  idempotency_key VARCHAR(120) NOT NULL,
  request_hash VARCHAR(80) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT chk_community_failure_review_outcome
    CHECK (outcome IN ('useful', 'misleading', 'insufficient_evidence', 'uncertain')),
  CONSTRAINT uq_community_failure_review_intent
    UNIQUE (reviewer_id, idempotency_key),
  CONSTRAINT uq_community_failure_review_actor_suggestion
    UNIQUE (task_id, reviewer_id, suggestion_hash)
);

CREATE INDEX IF NOT EXISTS idx_community_failure_reviews_execution
  ON community_failure_reviews(execution_id, task_id);

CREATE OR REPLACE FUNCTION protect_community_failure_review_mutation()
RETURNS TRIGGER AS $$ BEGIN
  RAISE EXCEPTION 'Community failure reviews are append-only' USING ERRCODE = '55000';
END; $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_community_failure_review_immutable ON community_failure_reviews;
CREATE TRIGGER trg_community_failure_review_immutable
  BEFORE UPDATE OR DELETE ON community_failure_reviews
  FOR EACH ROW EXECUTE FUNCTION protect_community_failure_review_mutation();
