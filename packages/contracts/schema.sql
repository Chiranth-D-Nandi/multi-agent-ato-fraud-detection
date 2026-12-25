-- Frozen PostgreSQL 16 contracts for ATO Watchdog 100x (Section 2)

CREATE TABLE IF NOT EXISTS txn_stream (
  id uuid PRIMARY KEY,
  ts timestamptz,
  account text,
  device text,
  sim text,
  amount numeric,
  geo text
);

CREATE OR REPLACE VIEW velocity_5m AS
  SELECT account, count(*) AS cnt
  FROM txn_stream
  WHERE ts > now() - interval '5 minutes'
  GROUP BY account;

CREATE TABLE IF NOT EXISTS memory (
  id uuid PRIMARY KEY,
  role text,
  body text,
  provenance text,
  valid_from timestamptz,
  valid_to timestamptz,
  status text
);

CREATE TABLE IF NOT EXISTS quarantine (
  id uuid PRIMARY KEY,
  memory_id uuid,
  reason text,
  created_at timestamptz
);

CREATE TABLE IF NOT EXISTS decision_edges (
  parent uuid,
  child uuid,
  kind text
);

CREATE TABLE IF NOT EXISTS benchmark_runs (
  arm text,
  seed int,
  detection float,
  fp float,
  p95 float,
  cost float,
  leakage float
);

ALTER TABLE memory ENABLE ROW LEVEL SECURITY;

-- Supporting views and policies for role-scoped separation
CREATE OR REPLACE VIEW velocity_1m AS
  SELECT account, count(*) AS cnt
  FROM txn_stream
  WHERE ts > now() - interval '1 minute'
  GROUP BY account;

CREATE OR REPLACE VIEW velocity_1h AS
  SELECT account, count(*) AS cnt
  FROM txn_stream
  WHERE ts > now() - interval '1 hour'
  GROUP BY account;

CREATE POLICY IF NOT EXISTS memory_role_isolation ON memory
  USING (role = current_setting('app.current_role', true));
