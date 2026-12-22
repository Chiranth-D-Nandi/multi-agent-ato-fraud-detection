-- ATO Watchtower — system of record (AMP Postgres-in-context / local Postgres 16)
BEGIN;

CREATE TABLE IF NOT EXISTS events (
  event_id        TEXT PRIMARY KEY,
  seed            INTEGER NOT NULL,
  seq             INTEGER NOT NULL,
  ts              TIMESTAMPTZ NOT NULL,
  account_id      TEXT NOT NULL,
  event_type      TEXT NOT NULL CHECK (event_type IN (
                    'login_success','login_fail','new_device','password_reset_request',
                    'password_reset_confirm','geo_change','support_contact',
                    'support_verification','small_txn','txn_attempt','payout_attempt')),
  channel         TEXT NOT NULL CHECK (channel IN ('login','device','support','transaction')),
  ip              TEXT CHECK (ip IS NULL OR ip ~ '^(10\.|192\.168\.|198\.51\.100\.|203\.0\.113\.)'),
  device_id       TEXT,
  geo             TEXT,
  amount_usd      NUMERIC(12,2),
  payload_text    TEXT,
  is_planted_ato  BOOLEAN NOT NULL DEFAULT FALSE,
  planted_group   TEXT,          -- 'ato_fast_01' … 'ato_dfarm_03'
  benign_group    TEXT,          -- 'ben_travel_01' … 'ben_highamt_06'
  UNIQUE (seed, seq)
);
CREATE INDEX IF NOT EXISTS idx_events_acct_ts  ON events (account_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_dev_ts   ON events (device_id, ts) WHERE device_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_events_type_ts  ON events (event_type, ts);
CREATE INDEX IF NOT EXISTS idx_events_group    ON events (planted_group, benign_group);

CREATE TABLE IF NOT EXISTS signals (
  signal_id    TEXT PRIMARY KEY,
  memory_id    TEXT NOT NULL,             -- id returned by Meko/local adapter
  datapack     TEXT NOT NULL CHECK (datapack = 'signals'),
  kind         TEXT NOT NULL CHECK (kind IN
                 ('LOGIN_ANOMALY','DEVICE_ANOMALY','GEO_ANOMALY','SUPPORT_RISK','TXN_ANOMALY')),
  event_ids    TEXT[] NOT NULL,           -- MUST be non-empty, all existing (EGAP)
  ts           TIMESTAMPTZ NOT NULL,
  agent        TEXT NOT NULL CHECK (agent IN
                 ('login_agent','device_agent','support_agent','transaction_agent')),
  text         TEXT NOT NULL,
  text_hash    TEXT NOT NULL UNIQUE,      -- sha256(normalized text) → duplicate refusal
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_signals_ts ON signals (ts);

CREATE TABLE IF NOT EXISTS patterns (
  pattern_id         TEXT PRIMARY KEY,
  memory_id          TEXT,
  datapack           TEXT NOT NULL DEFAULT 'patterns',
  text               TEXT NOT NULL,
  evidence_event_ids TEXT[] NOT NULL,
  valid_from         TIMESTAMPTZ NOT NULL,
  valid_to           TIMESTAMPTZ,          -- set when superseded (BPV)
  superseded_by      TEXT REFERENCES patterns (pattern_id),
  revoked_at         TIMESTAMPTZ,          -- set by revocation (serving filter)
  created_by         TEXT NOT NULL,        -- 'lead_investigator'
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (superseded_by IS NULL OR valid_to IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_patterns_live ON patterns (valid_from, valid_to)
  WHERE superseded_by IS NULL AND revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS lineage (
  lineage_id   BIGSERIAL PRIMARY KEY,
  ts           TIMESTAMPTZ NOT NULL DEFAULT now(),
  trace_id     TEXT NOT NULL,
  decision_id  TEXT,
  actor        TEXT NOT NULL,   -- agent name | egate | pipeline | ui | reviewer
  action       TEXT NOT NULL CHECK (action IN (
                 'memory_add','memory_search','kb_search','sql_query','gate_allow',
                 'gate_deny','promote','supersede','revoke','restore','access_deny',
                 'approve','approve_deny','checkpoint','resume','trace_emit','artifact_put',
                 'feedback_ingest','candidate_propose','candidate_approve','candidate_reject','drift_alert')),
  ref_type     TEXT,            -- 'event'|'memory'|'pattern'|'artifact'|'sql'|'datapack'|'approval'|'tombstone'
  ref_id       TEXT,
  detail       JSONB NOT NULL DEFAULT '{}'::jsonb,
  outcome      TEXT NOT NULL CHECK (outcome IN ('ok','deny','error'))
);
CREATE INDEX IF NOT EXISTS idx_lineage_trace ON lineage (trace_id, ts);
CREATE INDEX IF NOT EXISTS idx_lineage_dec   ON lineage (decision_id);
CREATE INDEX IF NOT EXISTS idx_lineage_act   ON lineage (action, ts);

CREATE TABLE IF NOT EXISTS revocations (
  revocation_id TEXT PRIMARY KEY,
  pattern_id    TEXT NOT NULL REFERENCES patterns (pattern_id),
  revoked_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  reason        TEXT NOT NULL,
  actor         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tombstones (
  tombstone_id    TEXT PRIMARY KEY,
  layer           TEXT NOT NULL CHECK (layer IN ('l0','l1')),
  ref_type        TEXT NOT NULL CHECK (ref_type IN ('conversation','signal','pattern','artifact')),
  ref_id          TEXT NOT NULL,
  reason_code     TEXT NOT NULL CHECK (reason_code IN
                    ('DUPLICATE','LOW_RELEVANCE','SUPERSEDED','PRIVACY_FILTER','GATE_DENY','EXPIRED')),
  reason_detail   TEXT,
  content         JSONB NOT NULL,           -- full discarded payload → restore source
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  restored_at     TIMESTAMPTZ,
  restored_ref_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_tombstones_open ON tombstones (created_at) WHERE restored_at IS NULL;

CREATE TABLE IF NOT EXISTS checkpoints (
  run_key    TEXT PRIMARY KEY,              -- '{arm}:{seed}'
  last_seq   INTEGER NOT NULL,
  state      JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS approvals (
  approval_id  TEXT PRIMARY KEY,
  trace_id     TEXT NOT NULL,               -- loopjacking binding (2.6.4)
  request_hash TEXT NOT NULL,               -- sha256 of canonical pending-request JSON
  status       TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired')),
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  decided_at   TIMESTAMPTZ,
  decider      TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals (status, created_at);

CREATE TABLE IF NOT EXISTS feedback (
  feedback_id   TEXT PRIMARY KEY,              -- fb_{seed}_{n:05d}
  decision_id   TEXT,                          -- may be NULL for session-level outcomes
  event_id      TEXT,
  account_id    TEXT,
  outcome       TEXT NOT NULL CHECK (outcome IN
                  ('confirmed_fraud','confirmed_benign','step_up_success','step_up_fail','unverified')),
  strength      TEXT NOT NULL CHECK (strength IN ('strong','weak')),
  source        TEXT NOT NULL CHECK (source IN ('ground_truth','analyst','subsequent_events')),
  session_k     INTEGER,
  ts            TIMESTAMPTZ NOT NULL,
  actor         TEXT NOT NULL,
  notes         TEXT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_feedback_dec ON feedback (decision_id);
CREATE INDEX IF NOT EXISTS idx_feedback_session ON feedback (session_k);

CREATE TABLE IF NOT EXISTS learning_candidates (
  candidate_id       TEXT PRIMARY KEY,         -- lc_{seed}_{n:05d}
  proposed_by        TEXT NOT NULL,            -- agent name
  kind               TEXT NOT NULL CHECK (kind IN ('NEW_PATTERN','PATTERN_REFINEMENT','KEYWORD_EXTEND')),
  text               TEXT NOT NULL,
  evidence_event_ids TEXT[] NOT NULL,
  feedback_ids       TEXT[] NOT NULL,          -- MUST be non-empty; >=1 strong OR >=2 weak
  status             TEXT NOT NULL CHECK (status IN ('pending','approved','rejected')),
  gate_reason        TEXT,                     -- on reject: NOT_FOUND|KIND_MISMATCH|TS_WINDOW|PII_FILTER|INSUFFICIENT_FEEDBACK|FORGED_FEEDBACK|DUPLICATE
  approval_id        TEXT,                     -- reuse approvals table binding (trace_id + request_hash)
  pattern_id         TEXT,                     -- on approve: bpv.promote result
  session_k          INTEGER,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  decided_at         TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_lc_status ON learning_candidates (status, session_k);

COMMIT;
