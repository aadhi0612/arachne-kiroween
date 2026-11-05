"""sync_runs: global (non-tenant) log of upstream data syncs, used for staleness reporting"""
from alembic import op

revision = "0002"
down_revision = "0001"


def upgrade():
    op.execute("""
CREATE TABLE sync_runs (
  id bigserial PRIMARY KEY, source text NOT NULL, status text NOT NULL CHECK (status IN ('ok','failed')),
  stats jsonb NOT NULL DEFAULT '{}', error text, finished_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX sync_runs_source_idx ON sync_runs (source, finished_at DESC);
DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='rem_app') THEN
  GRANT SELECT, INSERT ON sync_runs TO rem_app; GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO rem_app; END IF; END $$;""")


def downgrade():
    op.execute("DROP TABLE IF EXISTS sync_runs")
