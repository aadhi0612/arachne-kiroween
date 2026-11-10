"""metering: plans, per-person plan, append-only usage ledger, usage requests (per-person RLS via app.account_id)"""
from alembic import op

revision = "0004"
down_revision = "0003"

# Prices are not set yet: only Hatchling's numbers are decided; the paid plans carry placeholder limits ('TBD').
SQL = """
CREATE TABLE plans (
  code text PRIMARY KEY, name text NOT NULL, included_uses int NOT NULL CHECK (included_uses >= 0),
  repo_limit int CHECK (repo_limit >= 0), seat_limit int CHECK (seat_limit >= 0),
  overage_mode text NOT NULL CHECK (overage_mode IN ('blocked','metered','prepaid')),
  price_note text NOT NULL DEFAULT 'TBD', features jsonb NOT NULL DEFAULT '{}'::jsonb);
INSERT INTO plans(code, name, included_uses, repo_limit, seat_limit, overage_mode, price_note, features) VALUES
  ('hatchling', 'Hatchling', 3, 3, 1, 'blocked', 'free', '{}'),
  ('weaver', 'Weaver', 25, 10, 1, 'metered', 'TBD', '{}'),
  ('warden', 'Warden', 100, 50, 10, 'metered', 'TBD', '{"sso": true}'),
  ('king', 'King', 500, 200, 50, 'metered', 'TBD', '{"sso": true, "dedicated_runner": true}');
-- no row means Hatchling; plan changes come from billing (owner role), never from the person's own scope
CREATE TABLE account_plans (
  account_id uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  plan_code text NOT NULL REFERENCES plans(code), since timestamptz NOT NULL DEFAULT now());
-- Append-only ledger. Usage is counted per person = rows whose email_key OR identity_key matches the caller's
-- (salted HMACs computed app-side), so +tag/dot email variants share one allowance and the rows outlive account
-- deletion (deliberately no FK to accounts): delete-and-resign-up cannot reset the month. account_id is only the
-- RLS owner of the row. The only in-place change is the awaiting_approval flag on a reserve row.
CREATE TABLE usage_events (
  id bigserial PRIMARY KEY, account_id uuid NOT NULL, email_key text NOT NULL, identity_key text NOT NULL,
  job_id uuid, kind text NOT NULL CHECK (kind IN ('reserve','consume','release','grant')),
  period date NOT NULL, qty int NOT NULL DEFAULT 1 CHECK (qty > 0), reason text,
  awaiting_approval boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((kind = 'grant') = (job_id IS NULL)));
CREATE UNIQUE INDEX usage_events_one_reserve ON usage_events (job_id) WHERE kind = 'reserve';
CREATE UNIQUE INDEX usage_events_one_terminal ON usage_events (job_id) WHERE kind IN ('consume','release');
CREATE INDEX usage_events_email_period_idx ON usage_events (email_key, period);
CREATE INDEX usage_events_identity_period_idx ON usage_events (identity_key, period);
CREATE INDEX usage_events_account_idx ON usage_events (account_id);
CREATE TABLE usage_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  email_key text NOT NULL, identity_key text NOT NULL, message text NOT NULL CHECK (length(message) <= 2000),
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','granted','declined')),
  decided_by text, granted_qty int CHECK (granted_qty > 0), created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX usage_requests_account_idx ON usage_requests (account_id);
"""

# Internal helpers: not SECURITY DEFINER and not granted to rem_app; they run as the owner inside the definers below.
HELPERS = """
CREATE FUNCTION usage_assert_scope(p_account uuid) RETURNS void
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$ BEGIN
  IF p_account IS NULL OR p_account IS DISTINCT FROM nullif(current_setting('app.account_id', true), '')::uuid THEN
    RAISE EXCEPTION 'account scope mismatch' USING ERRCODE = '42501'; END IF; END $$;
-- system-only paths (reaper, admin grants) refuse any connection carrying a person scope
CREATE FUNCTION usage_assert_system() RETURNS void
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$ BEGIN
  IF coalesce(current_setting('app.account_id', true), '') <> '' THEN
    RAISE EXCEPTION 'system scope required' USING ERRCODE = '42501'; END IF; END $$;
-- callers inject the clock (tests use past times) but may not reach into the future to skip ahead a period
CREATE FUNCTION usage_assert_not_future(p_now timestamptz) RETURNS void
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$ BEGIN
  IF p_now IS NULL THEN RAISE EXCEPTION 'time required' USING ERRCODE = '22004'; END IF;
  IF p_now > now() + interval '5 minutes' THEN
    RAISE EXCEPTION 'p_now is in the future' USING ERRCODE = '22008'; END IF; END $$;
-- one lock per person: both keys, taken in a fixed order (no deadlock between overlapping people); the two-int
-- form keeps these locks apart from the single-bigint constants used by 0001 and the worker
CREATE FUNCTION usage_lock(p_email_key text, p_identity_key text) RETURNS void
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
DECLARE a int; b int; BEGIN
  IF coalesce(p_email_key, '') = '' OR coalesce(p_identity_key, '') = '' THEN
    RAISE EXCEPTION 'usage keys required' USING ERRCODE = '22004'; END IF;
  a := hashtext(p_email_key); b := hashtext(p_identity_key);
  PERFORM pg_advisory_xact_lock(727004, least(a, b));
  IF a <> b THEN PERFORM pg_advisory_xact_lock(727004, greatest(a, b)); END IF; END $$;
CREATE FUNCTION usage_tally(p_email_key text, p_identity_key text, p_period date)
  RETURNS TABLE(t_granted int, t_consumed int, t_reserved int)
LANGUAGE sql STABLE SET search_path = public, pg_temp AS $$
  SELECT coalesce(sum(e.qty) FILTER (WHERE e.kind = 'grant'), 0)::int,
         coalesce(sum(e.qty) FILTER (WHERE e.kind = 'consume'), 0)::int,
         coalesce(sum(e.qty) FILTER (WHERE e.kind = 'reserve' AND NOT EXISTS (
           SELECT 1 FROM usage_events t WHERE t.job_id = e.job_id AND t.kind IN ('consume','release'))), 0)::int
    FROM usage_events e
   WHERE e.period = p_period AND (e.email_key = p_email_key OR e.identity_key = p_identity_key) $$;
CREATE FUNCTION usage_plan_uses(p_account uuid) RETURNS int
LANGUAGE sql STABLE SET search_path = public, pg_temp AS $$
  SELECT coalesce((SELECT p.included_uses FROM account_plans ap JOIN plans p ON p.code = ap.plan_code
                    WHERE ap.account_id = p_account),
                  (SELECT included_uses FROM plans WHERE code = 'hatchling')) $$;
"""
HELPER_SIGS = ["usage_assert_scope(uuid)", "usage_assert_system()", "usage_assert_not_future(timestamptz)",
               "usage_lock(text, text)", "usage_tally(text, text, date)", "usage_plan_uses(uuid)"]

# The only write path to usage_events. Person-facing functions require p_account = app.account_id; the period is
# the UTC calendar month of p_now at reserve time and consume/release reuse the reserve row's period and keys.
FUNCTIONS = """
CREATE FUNCTION usage_reserve(p_account uuid, p_email_key text, p_identity_key text, p_job uuid, p_now timestamptz)
  RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE v_period date := date_trunc('month', p_now AT TIME ZONE 'UTC')::date; t record; BEGIN
  PERFORM usage_assert_scope(p_account);
  PERFORM usage_assert_not_future(p_now);
  PERFORM usage_lock(p_email_key, p_identity_key);
  IF p_job IS NULL THEN RAISE EXCEPTION 'job required' USING ERRCODE = '22004'; END IF;
  IF EXISTS (SELECT 1 FROM usage_events WHERE job_id = p_job AND kind = 'reserve') THEN
    -- a retried reserve of this person's still-live reservation is idempotent; anything else is a caller bug
    IF EXISTS (SELECT 1 FROM usage_events r WHERE r.job_id = p_job AND r.kind = 'reserve' AND r.account_id = p_account
                 AND NOT EXISTS (SELECT 1 FROM usage_events x WHERE x.job_id = p_job AND x.kind IN ('consume','release')))
    THEN RETURN 'ok'; END IF;
    RAISE EXCEPTION 'job already reserved' USING ERRCODE = '23505';
  END IF;
  SELECT * INTO t FROM usage_tally(p_email_key, p_identity_key, v_period);
  IF t.t_consumed + t.t_reserved >= usage_plan_uses(p_account) + t.t_granted THEN RETURN 'quota_exhausted'; END IF;
  INSERT INTO usage_events(account_id, email_key, identity_key, job_id, kind, period, created_at)
    VALUES (p_account, p_email_key, p_identity_key, p_job, 'reserve', v_period, p_now);
  RETURN 'ok'; END $$;
-- idempotent: a second consume, or a consume after release, hits the one-terminal-row index and does nothing.
-- Returns true when the use is counted (now or already), false when the reservation was already released
-- (e.g. reaped) so the caller can alert on a PR that went uncounted.
CREATE FUNCTION usage_consume(p_account uuid, p_job uuid, p_now timestamptz) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r usage_events%ROWTYPE; BEGIN
  PERFORM usage_assert_scope(p_account);
  SELECT * INTO r FROM usage_events WHERE job_id = p_job AND kind = 'reserve' AND account_id = p_account;
  IF NOT FOUND THEN RAISE EXCEPTION 'no reservation for job' USING ERRCODE = 'P0002'; END IF;
  PERFORM usage_lock(r.email_key, r.identity_key);
  INSERT INTO usage_events(account_id, email_key, identity_key, job_id, kind, period, qty, created_at)
    VALUES (r.account_id, r.email_key, r.identity_key, p_job, 'consume', r.period, r.qty, coalesce(p_now, now()))
    ON CONFLICT (job_id) WHERE kind IN ('consume','release') DO NOTHING;
  RETURN EXISTS (SELECT 1 FROM usage_events WHERE job_id = p_job AND kind = 'consume'); END $$;
-- idempotent; a no-op after consume or when the job never got a reservation (e.g. it was refused)
CREATE FUNCTION usage_release(p_account uuid, p_job uuid, p_reason text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r usage_events%ROWTYPE; BEGIN
  PERFORM usage_assert_scope(p_account);
  SELECT * INTO r FROM usage_events WHERE job_id = p_job AND kind = 'reserve' AND account_id = p_account;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM usage_lock(r.email_key, r.identity_key);
  INSERT INTO usage_events(account_id, email_key, identity_key, job_id, kind, period, qty, reason)
    VALUES (r.account_id, r.email_key, r.identity_key, p_job, 'release', r.period, r.qty, p_reason)
    ON CONFLICT (job_id) WHERE kind IN ('consume','release') DO NOTHING; END $$;
-- a verified fix waiting for a human approval keeps its reservation for the (longer) hold age
CREATE FUNCTION usage_mark_awaiting(p_account uuid, p_job uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r usage_events%ROWTYPE; BEGIN
  PERFORM usage_assert_scope(p_account);
  SELECT * INTO r FROM usage_events WHERE job_id = p_job AND kind = 'reserve' AND account_id = p_account;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM usage_lock(r.email_key, r.identity_key);
  UPDATE usage_events SET awaiting_approval = true
   WHERE id = r.id AND NOT EXISTS (SELECT 1 FROM usage_events x WHERE x.job_id = p_job AND x.kind IN ('consume','release'));
  END $$;
-- system path only (worker reaper; refused under a person scope). Takes no per-person lock: it only adds release
-- rows, the one-terminal-row index settles a race with consume, and a concurrent reserve can only see a higher count.
CREATE FUNCTION usage_reap(p_now timestamptz, p_max_age interval, p_hold_age interval, p_keep uuid[]) RETURNS int
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE n int; BEGIN
  PERFORM usage_assert_system();
  PERFORM usage_assert_not_future(p_now);
  IF p_max_age IS NULL OR p_hold_age IS NULL THEN
    RAISE EXCEPTION 'ages required' USING ERRCODE = '22004'; END IF;
  INSERT INTO usage_events(account_id, email_key, identity_key, job_id, kind, period, qty, reason, created_at)
  SELECT r.account_id, r.email_key, r.identity_key, r.job_id, 'release', r.period, r.qty, 'reaped', p_now
    FROM usage_events r
   WHERE r.kind = 'reserve'
     AND r.created_at < p_now - CASE WHEN r.awaiting_approval THEN p_hold_age ELSE p_max_age END
     AND r.job_id <> ALL (coalesce(p_keep, '{}'::uuid[]))
     AND NOT EXISTS (SELECT 1 FROM usage_events x WHERE x.job_id = r.job_id AND x.kind IN ('consume','release'))
  ON CONFLICT (job_id) WHERE kind IN ('consume','release') DO NOTHING;
  GET DIAGNOSTICS n = ROW_COUNT; RETURN n; END $$;
CREATE FUNCTION usage_status(p_account uuid, p_email_key text, p_identity_key text, p_now timestamptz)
  RETURNS TABLE(allowance int, consumed int, reserved int, remaining int, resets_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE v_period date := date_trunc('month', p_now AT TIME ZONE 'UTC')::date; t record; v_allow int; BEGIN
  PERFORM usage_assert_scope(p_account);
  PERFORM usage_lock(p_email_key, p_identity_key);
  SELECT * INTO t FROM usage_tally(p_email_key, p_identity_key, v_period);
  v_allow := usage_plan_uses(p_account) + t.t_granted;
  RETURN QUERY SELECT v_allow, t.t_consumed, t.t_reserved, greatest(v_allow - t.t_consumed - t.t_reserved, 0),
    ((v_period + interval '1 month')::timestamp AT TIME ZONE 'UTC'); END $$;
-- "Request more uses": the person files a request carrying their own keys; at most one pending per person
CREATE FUNCTION usage_request_create(p_account uuid, p_email_key text, p_identity_key text, p_message text)
  RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE v_id uuid; BEGIN
  PERFORM usage_assert_scope(p_account);
  PERFORM usage_lock(p_email_key, p_identity_key);
  IF EXISTS (SELECT 1 FROM usage_requests WHERE status = 'pending'
               AND (email_key = p_email_key OR identity_key = p_identity_key)) THEN
    RAISE EXCEPTION 'a request is already pending' USING ERRCODE = '23505'; END IF;
  INSERT INTO usage_requests(account_id, email_key, identity_key, message)
    VALUES (p_account, p_email_key, p_identity_key, p_message) RETURNING id INTO v_id;
  RETURN v_id; END $$;
-- extra uses, minted only against a recorded pending request (system scope: the admin path), for the
-- requester's period of p_now; the request is marked granted in the same transaction
CREATE FUNCTION usage_grant(p_request_id uuid, p_qty int, p_admin text, p_now timestamptz) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE q usage_requests%ROWTYPE; BEGIN
  PERFORM usage_assert_system();
  PERFORM usage_assert_not_future(p_now);
  IF coalesce(p_qty, 0) <= 0 OR coalesce(p_admin, '') = '' THEN
    RAISE EXCEPTION 'a positive quantity and the deciding admin are required' USING ERRCODE = '22023'; END IF;
  SELECT * INTO q FROM usage_requests WHERE id = p_request_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'no pending request' USING ERRCODE = 'P0002'; END IF;
  PERFORM usage_lock(q.email_key, q.identity_key);
  UPDATE usage_requests SET status = 'granted', granted_qty = p_qty, decided_by = p_admin
   WHERE id = p_request_id AND status = 'pending';
  IF NOT FOUND THEN RAISE EXCEPTION 'no pending request' USING ERRCODE = 'P0002'; END IF;
  INSERT INTO usage_events(account_id, email_key, identity_key, kind, period, qty, reason, created_at)
    VALUES (q.account_id, q.email_key, q.identity_key, 'grant', date_trunc('month', p_now AT TIME ZONE 'UTC')::date,
            p_qty, 'request ' || p_request_id::text, p_now); END $$;
"""
FUNCTION_SIGS = ["usage_reserve(uuid, text, text, uuid, timestamptz)", "usage_consume(uuid, uuid, timestamptz)",
                 "usage_release(uuid, uuid, text)", "usage_mark_awaiting(uuid, uuid)",
                 "usage_reap(timestamptz, interval, interval, uuid[])",
                 "usage_status(uuid, text, text, timestamptz)",
                 "usage_request_create(uuid, text, text, text)", "usage_grant(uuid, int, text, timestamptz)"]

ACCT = "nullif(current_setting('app.account_id', true), '')::uuid"
TABLES = ["plans", "account_plans", "usage_events", "usage_requests"]


def upgrade():
    op.execute(SQL)
    op.execute(HELPERS)
    op.execute(FUNCTIONS)
    for f in HELPER_SIGS + FUNCTION_SIGS:
        op.execute(f"REVOKE ALL ON FUNCTION {f} FROM PUBLIC")
    for t in TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY plans_read ON plans FOR SELECT USING (true)")
    for t in ("account_plans", "usage_events", "usage_requests"):
        op.execute(f"CREATE POLICY account_self_read ON {t} FOR SELECT USING (account_id = {ACCT})")
    # requests are filed (usage_request_create) and decided (usage_grant) only through the functions
    op.execute("""DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='rem_app') THEN
      GRANT SELECT ON plans, account_plans, usage_events, usage_requests TO rem_app;
      GRANT EXECUTE ON FUNCTION usage_reserve, usage_consume, usage_release, usage_mark_awaiting, usage_reap,
        usage_status, usage_request_create, usage_grant TO rem_app;
    END IF; END $$;""")


def downgrade():
    for f in FUNCTION_SIGS + HELPER_SIGS:
        op.execute(f"DROP FUNCTION IF EXISTS {f}")
    for t in ["usage_requests", "usage_events", "account_plans", "plans"]:
        op.execute(f"DROP TABLE IF EXISTS {t} CASCADE")
