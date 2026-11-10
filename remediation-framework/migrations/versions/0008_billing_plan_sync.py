"""billing: system-scope functions that read a subscription under lock, set the person's plan, and expire lapsed plans.
account_plans stays read-only to rem_app; only these definer functions write it."""
from alembic import op

revision = "0008"
down_revision = "0007"

FUNCTIONS = """
-- locks the person's subscription row (if any) so concurrent webhooks for one person serialise
CREATE FUNCTION billing_subscription_lock(p_account uuid) RETURNS TABLE (plan_code text, status text,
  current_period_end timestamptz, grace_until timestamptz, provider_event_ts timestamptz, last_event_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN
  PERFORM usage_assert_system();
  PERFORM pg_advisory_xact_lock(hashtextextended('billing:' || p_account::text, 0));
  RETURN QUERY SELECT s.plan_code, s.status, s.current_period_end, s.grace_until, s.provider_event_ts, s.last_event_id
    FROM subscriptions s WHERE s.account_id = p_account;
  END $$;
CREATE FUNCTION billing_set_plan(p_account uuid, p_plan text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN
  PERFORM usage_assert_system();
  INSERT INTO account_plans(account_id, plan_code) VALUES (p_account, p_plan)
    ON CONFLICT (account_id) DO UPDATE SET plan_code = excluded.plan_code, since = now()
    WHERE account_plans.plan_code <> excluded.plan_code;
  END $$;
-- reverts people whose past_due grace or canceled period has run out; returns the people changed. Each person is locked
-- (the same lock webhooks take) and re-checked in a fresh statement, so a reactivation that committed meanwhile wins.
CREATE FUNCTION billing_expire(p_now timestamptz) RETURNS SETOF uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r record; BEGIN
  PERFORM usage_assert_system();
  FOR r IN SELECT ap.account_id FROM account_plans ap JOIN subscriptions s ON s.account_id = ap.account_id
            WHERE ap.plan_code <> 'hatchling'
              AND ((s.status = 'past_due' AND s.grace_until IS NOT NULL AND s.grace_until <= p_now)
                OR (s.status = 'canceled' AND coalesce(s.current_period_end, p_now) <= p_now)) LOOP
    PERFORM pg_advisory_xact_lock(hashtextextended('billing:' || r.account_id::text, 0));
    UPDATE account_plans ap SET plan_code = 'hatchling', since = now()
      FROM subscriptions s WHERE ap.account_id = r.account_id AND s.account_id = ap.account_id AND ap.plan_code <> 'hatchling'
       AND ((s.status = 'past_due' AND s.grace_until IS NOT NULL AND s.grace_until <= p_now)
         OR (s.status = 'canceled' AND coalesce(s.current_period_end, p_now) <= p_now));
    IF FOUND THEN RETURN NEXT r.account_id; END IF;
  END LOOP;
  END $$;
-- internal helper (owner only): may this person's next use go beyond the allowance as a metered overage?
-- Needs a metered plan AND an active/trialing subscription on that same plan; blocked/prepaid plans, lapsed or
-- past_due subscriptions, and people with no subscription never qualify.
CREATE FUNCTION usage_overage_allowed(p_account uuid) RETURNS boolean
LANGUAGE sql STABLE SET search_path = public, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM account_plans ap JOIN plans p ON p.code = ap.plan_code
                   JOIN subscriptions s ON s.account_id = ap.account_id AND s.plan_code = ap.plan_code
                  WHERE ap.account_id = p_account AND p.overage_mode = 'metered' AND s.status IN ('active', 'trialing')) $$;
-- ledger rows flag overage uses (past the allowance, on a metered plan) so they can be reported for billing
ALTER TABLE usage_events ADD COLUMN overage boolean NOT NULL DEFAULT false;
CREATE OR REPLACE FUNCTION usage_reserve(p_account uuid, p_email_key text, p_identity_key text, p_job uuid, p_now timestamptz)
  RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE v_period date := date_trunc('month', p_now AT TIME ZONE 'UTC')::date; t record; v_over boolean := false; BEGIN
  PERFORM usage_assert_scope(p_account);
  PERFORM usage_assert_not_future(p_now);
  PERFORM usage_lock(p_email_key, p_identity_key);
  IF p_job IS NULL THEN RAISE EXCEPTION 'job required' USING ERRCODE = '22004'; END IF;
  IF EXISTS (SELECT 1 FROM usage_events WHERE job_id = p_job AND kind = 'reserve') THEN
    IF EXISTS (SELECT 1 FROM usage_events r WHERE r.job_id = p_job AND r.kind = 'reserve' AND r.account_id = p_account
                 AND NOT EXISTS (SELECT 1 FROM usage_events x WHERE x.job_id = p_job AND x.kind IN ('consume','release')))
    THEN RETURN 'ok'; END IF;
    RAISE EXCEPTION 'job already reserved' USING ERRCODE = '23505';
  END IF;
  SELECT * INTO t FROM usage_tally(p_email_key, p_identity_key, v_period);
  IF t.t_consumed + t.t_reserved >= usage_plan_uses(p_account) + t.t_granted THEN
    IF NOT usage_overage_allowed(p_account) THEN RETURN 'quota_exhausted'; END IF;
    v_over := true;
  END IF;
  INSERT INTO usage_events(account_id, email_key, identity_key, job_id, kind, period, created_at, overage)
    VALUES (p_account, p_email_key, p_identity_key, p_job, 'reserve', v_period, p_now, v_over);
  RETURN 'ok'; END $$;
CREATE OR REPLACE FUNCTION usage_consume(p_account uuid, p_job uuid, p_now timestamptz) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r usage_events%ROWTYPE; BEGIN
  PERFORM usage_assert_scope(p_account);
  SELECT * INTO r FROM usage_events WHERE job_id = p_job AND kind = 'reserve' AND account_id = p_account;
  IF NOT FOUND THEN RAISE EXCEPTION 'no reservation for job' USING ERRCODE = 'P0002'; END IF;
  PERFORM usage_lock(r.email_key, r.identity_key);
  INSERT INTO usage_events(account_id, email_key, identity_key, job_id, kind, period, qty, created_at, overage)
    VALUES (r.account_id, r.email_key, r.identity_key, p_job, 'consume', r.period, r.qty, coalesce(p_now, now()), r.overage)
    ON CONFLICT (job_id) WHERE kind IN ('consume','release') DO NOTHING;
  RETURN EXISTS (SELECT 1 FROM usage_events WHERE job_id = p_job AND kind = 'consume'); END $$;
"""
OLD_LEDGER = """
CREATE OR REPLACE FUNCTION usage_reserve(p_account uuid, p_email_key text, p_identity_key text, p_job uuid, p_now timestamptz)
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
CREATE OR REPLACE FUNCTION usage_consume(p_account uuid, p_job uuid, p_now timestamptz) RETURNS boolean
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
"""
SIGS = ["billing_subscription_lock(uuid)", "billing_set_plan(uuid, text)", "billing_expire(timestamptz)"]
HELPER_SIGS = ["usage_overage_allowed(uuid)"]


def upgrade():
    op.execute(FUNCTIONS)
    for f in SIGS + HELPER_SIGS:
        op.execute(f"REVOKE ALL ON FUNCTION {f} FROM PUBLIC")
    op.execute("""DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='rem_app') THEN
      GRANT EXECUTE ON FUNCTION billing_subscription_lock, billing_set_plan, billing_expire TO rem_app;
    END IF; END $$;""")


def downgrade():
    op.execute(OLD_LEDGER)      # the 0004 bodies, before dropping what the new ones reference
    op.execute("DROP FUNCTION IF EXISTS usage_overage_allowed(uuid)")
    op.execute("ALTER TABLE usage_events DROP COLUMN IF EXISTS overage")
    for f in SIGS:
        op.execute(f"DROP FUNCTION IF EXISTS {f}")
