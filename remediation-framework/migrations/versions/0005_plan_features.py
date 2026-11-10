"""plan features: auto_safe flag (Warden/King only) and seat_emails(), the member list entitlements needs for seat counting"""
from alembic import op

revision = "0005"
down_revision = "0004"


# RLS lets a tenant scope see memberships but not other people's account rows; seat counting needs each live member's
# id and exact email (to dedupe pending invites), so this answers only for the tenant named in app.tenant_id.
SEAT_FN = """
CREATE FUNCTION seat_emails(p_tenant uuid) RETURNS TABLE(account_id uuid, email_exact text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN
  IF p_tenant IS DISTINCT FROM nullif(current_setting('app.tenant_id', true), '')::uuid THEN
    RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE = '42501'; END IF;
  RETURN QUERY SELECT a.id, a.email_exact FROM memberships m JOIN accounts a ON a.id = m.account_id
   WHERE m.tenant_id = p_tenant AND a.deleted_at IS NULL; END $$;
REVOKE ALL ON FUNCTION seat_emails(uuid) FROM PUBLIC;
DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='rem_app') THEN
  GRANT EXECUTE ON FUNCTION seat_emails(uuid) TO rem_app; END IF; END $$;"""


def upgrade():
    op.execute(SEAT_FN)
    op.execute("""
      UPDATE plans SET features = features || '{"auto_safe": false}'::jsonb WHERE code IN ('hatchling','weaver');
      UPDATE plans SET features = features || '{"auto_safe": true}'::jsonb WHERE code IN ('warden','king');""")


def downgrade():
    op.execute("DROP FUNCTION IF EXISTS seat_emails(uuid)")
    op.execute("UPDATE plans SET features = features - 'auto_safe'")
