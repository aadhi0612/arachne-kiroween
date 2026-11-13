"""mcp_tokens: personal access tokens for MCP clients (per-person RLS via app.account_id, like sessions).

Only the SHA-256 of the token secret is stored; the raw value is shown to the person once at creation. Lookup happens
before the person is known, so it goes through the SECURITY DEFINER function `mcp_token_lookup` (equality on the hash,
live unrevoked token of a live account only); everything else (create, list, revoke, last-used bump) runs under the
person's own RLS scope.
"""
from alembic import op

revision = "0009"
down_revision = "0008"

ACCT = "nullif(current_setting('app.account_id', true), '')::uuid"

SQL = """
CREATE TABLE mcp_tokens (
  id uuid PRIMARY KEY,
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  label text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 64),
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  revoked_at timestamptz);
CREATE INDEX mcp_tokens_account_idx ON mcp_tokens (account_id);
-- returns ids only, never the row; a revoked token or a deleted account never matches
CREATE FUNCTION mcp_token_lookup(p_token_hash text) RETURNS TABLE(token_id uuid, account_id uuid, tenant_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT t.id, t.account_id, t.tenant_id FROM mcp_tokens t JOIN accounts a ON a.id = t.account_id
   WHERE t.token_hash = p_token_hash AND t.revoked_at IS NULL AND a.deleted_at IS NULL $$;
"""


def upgrade():
    op.execute(SQL)
    op.execute("REVOKE ALL ON FUNCTION mcp_token_lookup(text) FROM PUBLIC")
    op.execute("ALTER TABLE mcp_tokens ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE mcp_tokens FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY account_self ON mcp_tokens USING (account_id = {ACCT}) WITH CHECK (account_id = {ACCT})")
    op.execute("""DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='rem_app') THEN
      GRANT SELECT, INSERT, UPDATE, DELETE ON mcp_tokens TO rem_app;
      GRANT EXECUTE ON FUNCTION mcp_token_lookup(text) TO rem_app;
    END IF; END $$;""")


def downgrade():
    op.execute("DROP FUNCTION IF EXISTS mcp_token_lookup(text)")
    op.execute("DROP TABLE IF EXISTS mcp_tokens CASCADE")
