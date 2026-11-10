"""plan features: add the auto_safe flag (Warden and King may run auto mode; Hatchling and Weaver may not)"""
from alembic import op

revision = "0005"
down_revision = "0004"


def upgrade():
    op.execute("""
      UPDATE plans SET features = features || '{"auto_safe": false}'::jsonb WHERE code IN ('hatchling','weaver');
      UPDATE plans SET features = features || '{"auto_safe": true}'::jsonb WHERE code IN ('warden','king');""")


def downgrade():
    op.execute("UPDATE plans SET features = features - 'auto_safe'")
