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
-- reverts people whose past_due grace or canceled period has run out; returns the people changed
CREATE FUNCTION billing_expire(p_now timestamptz) RETURNS SETOF uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN
  PERFORM usage_assert_system();
  RETURN QUERY UPDATE account_plans ap SET plan_code = 'hatchling', since = now()
    FROM subscriptions s WHERE s.account_id = ap.account_id AND ap.plan_code <> 'hatchling'
      AND ((s.status = 'past_due' AND s.grace_until IS NOT NULL AND s.grace_until <= p_now)
        OR (s.status = 'canceled' AND coalesce(s.current_period_end, p_now) <= p_now))
    RETURNING ap.account_id;
  END $$;
"""
SIGS = ["billing_subscription_lock(uuid)", "billing_set_plan(uuid, text)", "billing_expire(timestamptz)"]


def upgrade():
    op.execute(FUNCTIONS)
    for f in SIGS:
        op.execute(f"REVOKE ALL ON FUNCTION {f} FROM PUBLIC")
    op.execute("""DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='rem_app') THEN
      GRANT EXECUTE ON FUNCTION billing_subscription_lock, billing_set_plan, billing_expire TO rem_app;
    END IF; END $$;""")


def downgrade():
    for f in SIGS:
        op.execute(f"DROP FUNCTION IF EXISTS {f}")
