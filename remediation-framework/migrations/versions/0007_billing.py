"""billing: provider-neutral customers, subscriptions, invoice mirror, webhook inbox, placeholder usage reports.
Per-person tables use account RLS (read-only to rem_app); every write goes through system-scope definer functions."""
from alembic import op

revision = "0007"
down_revision = "0006"

SQL = """
CREATE TABLE billing_customers (
  account_id uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  provider text NOT NULL, provider_customer_id text NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
-- one subscription per person; (provider_event_ts, last_event_id) is the monotonic ordering key, compared lexicographically so two events in the
-- same instant still order deterministically: an event not strictly after the stored one is ignored
CREATE TABLE subscriptions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id uuid NOT NULL UNIQUE REFERENCES accounts(id) ON DELETE CASCADE,
  plan_code text NOT NULL REFERENCES plans(code),
  status text NOT NULL CHECK (status IN ('trialing','active','past_due','canceled')),
  current_period_end timestamptz, grace_until timestamptz, provider_subscription_id text,
  provider_event_ts timestamptz NOT NULL, last_event_id text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now());
-- mirror only: the provider stays the source of truth
CREATE TABLE invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  provider_invoice_id text NOT NULL UNIQUE, amount_minor bigint NOT NULL, currency text NOT NULL,
  status text NOT NULL, url text, created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX invoices_account_idx ON invoices (account_id);
-- global webhook inbox: no person scope, reachable only through the functions below
CREATE TABLE billing_events (
  provider text NOT NULL, event_id text NOT NULL, received_at timestamptz NOT NULL DEFAULT now(),
  payload jsonb NOT NULL, processed_at timestamptz, PRIMARY KEY (provider, event_id));
CREATE TABLE billing_usage_reports (
  idempotency_key text PRIMARY KEY, account_id uuid NOT NULL, qty int NOT NULL CHECK (qty > 0),
  created_at timestamptz NOT NULL DEFAULT now());
"""

# usage_assert_system() comes from 0004: refuses any connection carrying a person scope
FUNCTIONS = """
CREATE FUNCTION billing_upsert_customer(p_account uuid, p_provider text, p_customer_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN
  PERFORM usage_assert_system();
  INSERT INTO billing_customers(account_id, provider, provider_customer_id) VALUES (p_account, p_provider, p_customer_id)
    ON CONFLICT (account_id) DO UPDATE SET provider = excluded.provider, provider_customer_id = excluded.provider_customer_id;
  END $$;
-- true when applied; false when (p_event_ts, p_event_id) is not strictly after the stored pair (out-of-order / replay)
CREATE FUNCTION billing_apply_subscription(p_account uuid, p_plan text, p_status text, p_period_end timestamptz,
  p_provider_sub text, p_event_ts timestamptz, p_event_id text, p_grace_until timestamptz) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN
  PERFORM usage_assert_system();
  IF p_event_ts IS NULL OR coalesce(p_event_id, '') = '' THEN
    RAISE EXCEPTION 'event time and id required' USING ERRCODE = '22004'; END IF;
  INSERT INTO subscriptions(account_id, plan_code, status, current_period_end, grace_until, provider_subscription_id, provider_event_ts, last_event_id)
    VALUES (p_account, p_plan, p_status, p_period_end, p_grace_until, p_provider_sub, p_event_ts, p_event_id)
    ON CONFLICT (account_id) DO UPDATE SET plan_code = excluded.plan_code, status = excluded.status,
      current_period_end = excluded.current_period_end, grace_until = excluded.grace_until,
      provider_subscription_id = excluded.provider_subscription_id, provider_event_ts = excluded.provider_event_ts,
      last_event_id = excluded.last_event_id, updated_at = now()
    WHERE (subscriptions.provider_event_ts, subscriptions.last_event_id) < (excluded.provider_event_ts, excluded.last_event_id);
  RETURN FOUND; END $$;
CREATE FUNCTION billing_record_invoice(p_account uuid, p_provider_invoice text, p_amount_minor bigint, p_currency text,
  p_status text, p_url text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN
  PERFORM usage_assert_system();
  INSERT INTO invoices(account_id, provider_invoice_id, amount_minor, currency, status, url)
    VALUES (p_account, p_provider_invoice, p_amount_minor, p_currency, p_status, p_url)
    ON CONFLICT (provider_invoice_id) DO UPDATE SET amount_minor = excluded.amount_minor, currency = excluded.currency,
      status = excluded.status, url = excluded.url WHERE invoices.account_id = excluded.account_id;
  END $$;
-- true if the event should be processed: it is new, or was recorded but never marked processed (a crash between
-- record and process must not lose it when the provider retries); false only once it is already processed
CREATE FUNCTION billing_record_event(p_provider text, p_event_id text, p_payload jsonb) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN
  PERFORM usage_assert_system();
  INSERT INTO billing_events(provider, event_id, payload) VALUES (p_provider, p_event_id, p_payload)
    ON CONFLICT (provider, event_id) DO NOTHING;
  IF FOUND THEN RETURN true; END IF;
  RETURN EXISTS (SELECT 1 FROM billing_events WHERE provider = p_provider AND event_id = p_event_id AND processed_at IS NULL);
  END $$;
CREATE FUNCTION billing_mark_event_processed(p_provider text, p_event_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN
  PERFORM usage_assert_system();
  UPDATE billing_events SET processed_at = now() WHERE provider = p_provider AND event_id = p_event_id AND processed_at IS NULL;
  END $$;
-- placeholder provider only: true when the key is new
CREATE FUNCTION billing_usage_report(p_key text, p_account uuid, p_qty int) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN
  PERFORM usage_assert_system();
  INSERT INTO billing_usage_reports(idempotency_key, account_id, qty) VALUES (p_key, p_account, p_qty)
    ON CONFLICT (idempotency_key) DO NOTHING;
  RETURN FOUND; END $$;
"""
SIGS = ["billing_upsert_customer(uuid, text, text)",
        "billing_apply_subscription(uuid, text, text, timestamptz, text, timestamptz, text, timestamptz)",
        "billing_record_invoice(uuid, text, bigint, text, text, text)", "billing_record_event(text, text, jsonb)",
        "billing_mark_event_processed(text, text)", "billing_usage_report(text, uuid, int)"]
ACCT = "nullif(current_setting('app.account_id', true), '')::uuid"
PERSON_TABLES = ["billing_customers", "subscriptions", "invoices"]


def upgrade():
    op.execute(SQL)
    op.execute(FUNCTIONS)
    for f in SIGS:
        op.execute(f"REVOKE ALL ON FUNCTION {f} FROM PUBLIC")
    for t in PERSON_TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY account_self_read ON {t} FOR SELECT USING (account_id = {ACCT})")
    op.execute("""DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='rem_app') THEN
      GRANT SELECT ON billing_customers, subscriptions, invoices TO rem_app;
      GRANT EXECUTE ON FUNCTION billing_upsert_customer, billing_apply_subscription, billing_record_invoice,
        billing_record_event, billing_mark_event_processed, billing_usage_report TO rem_app;
    END IF; END $$;""")


def downgrade():
    for f in SIGS:
        op.execute(f"DROP FUNCTION IF EXISTS {f}")
    for t in ["billing_usage_reports", "billing_events", "invoices", "subscriptions", "billing_customers"]:
        op.execute(f"DROP TABLE IF EXISTS {t} CASCADE")
