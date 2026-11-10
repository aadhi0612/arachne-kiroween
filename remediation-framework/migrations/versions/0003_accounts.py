"""accounts: people, identities, memberships, sessions, tombstones, invitations (per-person RLS via app.account_id)"""
from alembic import op

revision = "0003"
down_revision = "0002"

SQL = """
CREATE TABLE accounts (
  id uuid PRIMARY KEY, email text NOT NULL, email_norm text NOT NULL UNIQUE, display_name text,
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

ACCT = "nullif(current_setting('app.account_id', true), '')::uuid"
TEN = "nullif(current_setting('app.tenant_id', true), '')::uuid"
TABLES = ["accounts", "identities", "memberships", "identity_tombstones", "invitations", "sessions"]


def upgrade():
    op.execute(SQL)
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
    END IF; END $$;""")


def downgrade():
    for t in ["sessions", "invitations", "identity_tombstones", "memberships", "identities", "accounts"]:
        op.execute(f"DROP TABLE IF EXISTS {t} CASCADE")
