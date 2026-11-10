"""job owner for metering: jobs.account_id (nullable, no backfill), the reaper's in-flight job list, and the admin
list/decline functions for "request more uses" (system scope only)"""
from alembic import op

revision = "0006"
down_revision = "0005"

# jobs stay tenant-scoped (RLS unchanged); account_id names the person whose allowance the job draws on. Nullable:
# unmetered dev/test jobs and webhook jobs carry none.
SQL = """
ALTER TABLE jobs ADD COLUMN account_id uuid;
CREATE INDEX jobs_account_idx ON jobs (account_id);
"""

# System scope only (no tenant, no person): the reaper keeps reservations whose job is still in flight (queued, or
# running with a live lease), and the admin
# path reads and declines requests. usage_assert_system() comes from 0004.
FUNCTIONS = """
CREATE FUNCTION live_job_ids() RETURNS SETOF uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN
  PERFORM usage_assert_system();
  IF coalesce(current_setting('app.tenant_id', true), '') <> '' THEN
    RAISE EXCEPTION 'system scope required' USING ERRCODE = '42501'; END IF;
  RETURN QUERY SELECT id FROM jobs WHERE status = 'queued' OR (status = 'running' AND locked_until > now()); END $$;
CREATE FUNCTION usage_request_list(p_status text)
  RETURNS TABLE(id uuid, account_id uuid, message text, status text, decided_by text, granted_qty int, created_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN
  PERFORM usage_assert_system();
  RETURN QUERY SELECT r.id, r.account_id, r.message, r.status, r.decided_by, r.granted_qty, r.created_at
    FROM usage_requests r WHERE r.status = p_status ORDER BY r.created_at; END $$;
CREATE FUNCTION usage_request_decline(p_request_id uuid, p_admin text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN
  PERFORM usage_assert_system();
  IF coalesce(p_admin, '') = '' THEN RAISE EXCEPTION 'the deciding admin is required' USING ERRCODE = '22023'; END IF;
  UPDATE usage_requests SET status = 'declined', decided_by = p_admin WHERE id = p_request_id AND status = 'pending';
  IF NOT FOUND THEN RAISE EXCEPTION 'no pending request' USING ERRCODE = 'P0002'; END IF; END $$;
"""
SIGS = ["live_job_ids()", "usage_request_list(text)", "usage_request_decline(uuid, text)"]


def upgrade():
    op.execute(SQL)
    op.execute(FUNCTIONS)
    for f in SIGS:
        op.execute(f"REVOKE ALL ON FUNCTION {f} FROM PUBLIC")
    op.execute("""DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='rem_app') THEN
      GRANT EXECUTE ON FUNCTION live_job_ids, usage_request_list, usage_request_decline TO rem_app; END IF; END $$;""")


def downgrade():
    for f in SIGS:
        op.execute(f"DROP FUNCTION IF EXISTS {f}")
    op.execute("DROP INDEX IF EXISTS jobs_account_idx")
    op.execute("ALTER TABLE jobs DROP COLUMN IF EXISTS account_id")
