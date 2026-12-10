-- ProofGate PostgreSQL 16 Schema (Phase 1 Migration)

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  github_id BIGINT UNIQUE NOT NULL,
  username TEXT NOT NULL,
  avatar_url TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS repositories (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  github_repo_id BIGINT UNIQUE NOT NULL,
  full_name TEXT NOT NULL,
  installation_id BIGINT,
  config_jsonb JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS repo_members (
  repo_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('admin', 'reviewer', 'viewer')),
  PRIMARY KEY (repo_id, user_id)
);

CREATE TABLE IF NOT EXISTS scans (
  id UUID NOT NULL DEFAULT gen_random_uuid(),
  repo_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  pr_number INT,
  commit_sha TEXT NOT NULL,
  trigger_type TEXT NOT NULL CHECK (trigger_type IN ('webhook', 'cli', 'action')),
  gate_status TEXT NOT NULL CHECK (gate_status IN ('BLOCK', 'WARN', 'PASS')),
  duration_ms INT NOT NULL,
  files_read INT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (id, created_at),
  UNIQUE (repo_id, commit_sha, created_at)
) PARTITION BY RANGE (created_at);

-- Default partition for local dev; create monthly partitions in production
CREATE TABLE IF NOT EXISTS scans_default PARTITION OF scans DEFAULT;

CREATE INDEX IF NOT EXISTS idx_scans_repo_keyset
  ON scans (repo_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS findings (
  id UUID NOT NULL DEFAULT gen_random_uuid(),
  scan_id UUID NOT NULL,
  repo_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  cwe TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
  cvss_score NUMERIC(3, 1) NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('newly_introduced', 'pre_existing_relevant', 'pre_existing_unrelated', 'needs_human_review')),
  file_path TEXT NOT NULL,
  line INT NOT NULL,
  ast_hash TEXT NOT NULL,
  attack_path_jsonb JSONB NOT NULL DEFAULT '[]'::jsonb,
  verification_status TEXT CHECK (verification_status IN ('VERIFIED', 'TYPE_AND_RESCAN_VERIFIED', 'REJECTED')),
  patch_diff TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);

CREATE TABLE IF NOT EXISTS findings_default PARTITION OF findings DEFAULT;

CREATE INDEX IF NOT EXISTS idx_findings_scan_sev
  ON findings (scan_id, severity, status);

CREATE INDEX IF NOT EXISTS idx_findings_attack_path_gin
  ON findings USING GIN (attack_path_jsonb);

CREATE TABLE IF NOT EXISTS decisions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  repo_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  rule_cwe TEXT NOT NULL,
  file_path TEXT NOT NULL,
  symbol_name TEXT NOT NULL,
  ast_hash TEXT NOT NULL,
  decision_type TEXT NOT NULL CHECK (decision_type IN ('false_positive', 'mitigated_by_control', 'accepted_risk', 'fixed_verified')),
  rationale TEXT NOT NULL,
  decided_by UUID REFERENCES users(id) ON DELETE SET NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'suspended_drift', 'expired', 'revoked')),
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_decisions_lookup
  ON decisions (repo_id, ast_hash, status);

CREATE TABLE IF NOT EXISTS outbox_events (
  id BIGSERIAL PRIMARY KEY,
  aggregate_id UUID NOT NULL,
  event_type TEXT NOT NULL,
  payload_jsonb JSONB NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'completed', 'dead_letter')),
  attempts INT NOT NULL DEFAULT 0,
  next_retry_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_outbox_pending
  ON outbox_events (next_retry_at)
  WHERE status = 'pending';
