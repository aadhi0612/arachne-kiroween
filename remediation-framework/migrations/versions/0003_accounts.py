"""accounts: people, identities, memberships, sessions, tombstones, invitations (per-person RLS via app.account_id)"""
from alembic import op

revision = "0003"
down_revision = "0002"

SQL = """
CREATE TABLE accounts (
  id uuid PRIMARY KEY, email text NOT NULL, email_norm text NOT NULL UNIQUE, display_name text,
  personal_tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(), deleted_at timestamptz);
CREATE TABLE identities (
  provider text NOT NULL, subject text NOT NULL, account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  PRIMARY KEY (provider, subject));
CREATE INDEX identities_account_idx ON identities (account_id);
CREATE TABLE memberships (
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('owner','admin','member','viewer')),
  PRIMARY KEY (tenant_id, account_id));
CREATE INDEX memberships_account_idx ON memberships (account_id);
CREATE TABLE identity_tombstones (
  key_hash text PRIMARY KEY, period date NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE invitations (
  id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  email_norm text NOT NULL, role text NOT NULL CHECK (role IN ('admin','member','viewer')),
  token_hash text NOT NULL UNIQUE, expires_at timestamptz NOT NULL, accepted_at timestamptz);
CREATE INDEX invitations_tenant_idx ON invitations (tenant_id);
CREATE TABLE sessions (
  id_hash text PRIMARY KEY, account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  csrf_token text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL, revoked_at timestamptz);
CREATE INDEX sessions_account_idx ON sessions (account_id);
"""

# SECURITY DEFINER helpers for the steps RLS makes impossible before a person is known. Each returns at most one id
# (never a row), only acts on live accounts, and where it writes it requires the caller's app.account_id scope.
FUNCTIONS = """
CREATE FUNCTION account_by_identity(p_provider text, p_subject text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT a.id FROM identities i JOIN accounts a ON a.id = i.account_id
   WHERE i.provider = p_provider AND i.subject = p_subject AND a.deleted_at IS NULL $$;
CREATE FUNCTION account_by_email_norm(p_email_norm text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT id FROM accounts WHERE email_norm = p_email_norm AND deleted_at IS NULL $$;
CREATE FUNCTION create_account_with_personal_org(p_account uuid, p_tenant uuid, p_email text, p_email_norm text,
  p_display_name text, p_provider text, p_subject text, p_tenant_name text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN
  IF p_account IS DISTINCT FROM nullif(current_setting('app.account_id', true), '')::uuid THEN
    RAISE EXCEPTION 'account scope mismatch' USING ERRCODE = '42501'; END IF;
  INSERT INTO tenants(id, name) VALUES (p_tenant, p_tenant_name);
  INSERT INTO accounts(id, email, email_norm, display_name, personal_tenant_id)
    VALUES (p_account, p_email, p_email_norm, p_display_name, p_tenant);
  INSERT INTO identities(provider, subject, account_id) VALUES (p_provider, p_subject, p_account);
  INSERT INTO memberships(tenant_id, account_id, role) VALUES (p_tenant, p_account, 'owner');
  RETURN p_tenant; END $$;
-- single use: the claim is one UPDATE; bound to the invited email; never demotes an existing membership
CREATE FUNCTION accept_invitation(p_account uuid, p_token_hash text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE v_tenant uuid; v_role text; BEGIN
  IF p_account IS DISTINCT FROM nullif(current_setting('app.account_id', true), '')::uuid THEN
    RAISE EXCEPTION 'account scope mismatch' USING ERRCODE = '42501'; END IF;
  UPDATE invitations iv SET accepted_at = now()
   WHERE iv.token_hash = p_token_hash AND iv.accepted_at IS NULL AND iv.expires_at > now()
     AND iv.email_norm = (SELECT a.email_norm FROM accounts a WHERE a.id = p_account AND a.deleted_at IS NULL)
  RETURNING iv.tenant_id, iv.role INTO v_tenant, v_role;
  IF v_tenant IS NULL THEN RETURN NULL; END IF;
  INSERT INTO memberships(tenant_id, account_id, role) VALUES (v_tenant, p_account, v_role)
    ON CONFLICT (tenant_id, account_id) DO NOTHING;
  RETURN v_tenant; END $$;
-- removes only months before the current one, so a caller can never clear live tombstones
CREATE FUNCTION purge_identity_tombstones(p_before date) RETURNS int
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE n int; BEGIN
  DELETE FROM identity_tombstones
   WHERE period < least(p_before, date_trunc('month', now() AT TIME ZONE 'UTC')::date);
  GET DIAGNOSTICS n = ROW_COUNT; RETURN n; END $$;
"""
FUNCTION_SIGS = ["account_by_identity(text, text)", "account_by_email_norm(text)",
                 "create_account_with_personal_org(uuid, uuid, text, text, text, text, text, text)",
                 "accept_invitation(uuid, text)", "purge_identity_tombstones(date)"]

ACCT = "nullif(current_setting('app.account_id', true), '')::uuid"
TEN = "nullif(current_setting('app.tenant_id', true), '')::uuid"
TABLES = ["accounts", "identities", "memberships", "identity_tombstones", "invitations", "sessions"]


def upgrade():
    op.execute(SQL)
    op.execute(FUNCTIONS)
    for f in FUNCTION_SIGS:
        op.execute(f"REVOKE ALL ON FUNCTION {f} FROM PUBLIC")
    for t in TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY account_self ON accounts USING (id = {ACCT}) WITH CHECK (id = {ACCT})")
    for t in ("identities", "sessions"):
        op.execute(f"CREATE POLICY account_self ON {t} USING (account_id = {ACCT}) WITH CHECK (account_id = {ACCT})")
    # reads: tenant or person; writes: tenant scope only (a person cannot self-grant/promote); leaving allowed to the person
    op.execute(f"CREATE POLICY membership_select ON memberships FOR SELECT USING (tenant_id = {TEN} OR account_id = {ACCT})")
    op.execute(f"CREATE POLICY membership_insert ON memberships FOR INSERT WITH CHECK (tenant_id = {TEN})")
    op.execute(f"CREATE POLICY membership_update ON memberships FOR UPDATE USING (tenant_id = {TEN}) WITH CHECK (tenant_id = {TEN})")
    op.execute(f"CREATE POLICY membership_delete ON memberships FOR DELETE USING (tenant_id = {TEN} OR account_id = {ACCT})")
    op.execute(f"CREATE POLICY tenant_isolation ON invitations USING (tenant_id = {TEN}) WITH CHECK (tenant_id = {TEN})")
    # tombstones hold only salted hashes (no account link): globally readable/insertable so signup can check re-registration
    op.execute("CREATE POLICY tombstone_read ON identity_tombstones FOR SELECT USING (true)")
    op.execute("CREATE POLICY tombstone_ins ON identity_tombstones FOR INSERT WITH CHECK (true)")
    op.execute("""DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='rem_app') THEN
      GRANT SELECT, INSERT, UPDATE, DELETE ON accounts, identities, memberships, invitations, sessions TO rem_app;
      GRANT SELECT, INSERT ON identity_tombstones TO rem_app;
      GRANT EXECUTE ON FUNCTION account_by_identity, account_by_email_norm, create_account_with_personal_org,
        accept_invitation, purge_identity_tombstones TO rem_app;
    END IF; END $$;""")


def downgrade():
    for f in FUNCTION_SIGS:
        op.execute(f"DROP FUNCTION IF EXISTS {f}")
    for t in ["sessions", "invitations", "identity_tombstones", "memberships", "identities", "accounts"]:
        op.execute(f"DROP TABLE IF EXISTS {t} CASCADE")
