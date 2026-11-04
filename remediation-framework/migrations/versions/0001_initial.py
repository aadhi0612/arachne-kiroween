"""initial schema: tenants, projects, findings, jobs, approvals, audit (append-only), RLS"""
from alembic import op

revision = "0001"
down_revision = None

TENANT_TABLES = ["projects", "findings", "jobs", "job_events", "approvals", "webhook_deliveries", "tenant_secrets_ref"]

SQL = """
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE tenants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text UNIQUE NOT NULL,
  max_concurrency int NOT NULL DEFAULT 2 CHECK (max_concurrency > 0), created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE projects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES tenants(id),
  name text NOT NULL, scm_provider text NOT NULL DEFAULT 'github', repo text NOT NULL, local_path text,
  params jsonb NOT NULL DEFAULT '{}', created_at timestamptz NOT NULL DEFAULT now(), UNIQUE (tenant_id, repo), UNIQUE (tenant_id, id));
CREATE TABLE findings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES tenants(id),
  project_id uuid NOT NULL, FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id), package text NOT NULL, version text NOT NULL, advisory text NOT NULL,
  fix_state text NOT NULL, fixed_versions jsonb NOT NULL DEFAULT '[]', kev boolean NOT NULL DEFAULT false,
  epss double precision NOT NULL DEFAULT 0, summary text, status text NOT NULL DEFAULT 'open',
  created_at timestamptz NOT NULL DEFAULT now(), UNIQUE (project_id, package, version, advisory));
CREATE TABLE jobs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES tenants(id),
  project_id uuid NOT NULL, FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id), idempotency_key text NOT NULL,
  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','done','dead')),
  outcome text, attempts int NOT NULL DEFAULT 0, max_attempts int NOT NULL DEFAULT 3,
  run_after timestamptz NOT NULL DEFAULT now(), locked_by text, locked_until timestamptz,
  params jsonb NOT NULL DEFAULT '{}', result jsonb, error text,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, idempotency_key), UNIQUE (tenant_id, id));
CREATE INDEX jobs_claim_idx ON jobs (status, run_after);
CREATE TABLE job_events (
  id bigserial PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES tenants(id), job_id uuid NOT NULL, FOREIGN KEY (tenant_id, job_id) REFERENCES jobs(tenant_id, id),
  stage text NOT NULL, message text NOT NULL, ts timestamptz NOT NULL DEFAULT now());
CREATE TABLE approvals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES tenants(id),
  job_id uuid NOT NULL, FOREIGN KEY (tenant_id, job_id) REFERENCES jobs(tenant_id, id), kind text NOT NULL CHECK (kind IN ('major_bump','open_pr')),
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
  requested_by text, decided_by text, decided_at timestamptz, note text, created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (job_id, kind));
CREATE TABLE webhook_deliveries (
  tenant_id uuid NOT NULL REFERENCES tenants(id), delivery_id text NOT NULL, received_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, delivery_id));
CREATE TABLE tenant_secrets_ref (   -- pointers only (Secrets Manager name / KMS key arn); never secret values
  tenant_id uuid NOT NULL REFERENCES tenants(id), purpose text NOT NULL, secret_name text NOT NULL, kms_key_id text,
  PRIMARY KEY (tenant_id, purpose));
CREATE TABLE audit_log (
  id bigserial PRIMARY KEY, tenant_id uuid, actor text NOT NULL, action text NOT NULL, resource text,
  detail jsonb NOT NULL DEFAULT '{}', prev_hash text NOT NULL, hash text NOT NULL, ts timestamptz NOT NULL DEFAULT now());
CREATE FUNCTION audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
  RAISE EXCEPTION 'audit_log is append-only'; END $$;
CREATE TRIGGER audit_no_update BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_immutable();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_log FOR EACH STATEMENT EXECUTE FUNCTION audit_immutable();

-- append with hash chain, serialised by an advisory lock
CREATE FUNCTION audit_append(p_tenant uuid, p_actor text, p_action text, p_resource text, p_detail jsonb)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE prev text; h text; ts_now timestamptz := clock_timestamp(); new_id bigint; BEGIN
  PERFORM pg_advisory_xact_lock(727001);
  SELECT hash INTO prev FROM audit_log ORDER BY id DESC LIMIT 1;
  prev := COALESCE(prev, repeat('0', 64));
  h := encode(digest(prev || coalesce(p_tenant::text,'') || p_actor || p_action || coalesce(p_resource,'') || p_detail::text || ts_now::text, 'sha256'), 'hex');
  INSERT INTO audit_log (tenant_id, actor, action, resource, detail, prev_hash, hash, ts)
    VALUES (p_tenant, p_actor, p_action, p_resource, p_detail, prev, h, ts_now) RETURNING id INTO new_id;
  RETURN new_id; END $$;
CREATE FUNCTION audit_verify() RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE r record; prev text := repeat('0', 64); h text; BEGIN   -- returns id of first broken row or 0
  FOR r IN SELECT * FROM audit_log ORDER BY id LOOP
    h := encode(digest(prev || coalesce(r.tenant_id::text,'') || r.actor || r.action || coalesce(r.resource,'') || r.detail::text || r.ts::text, 'sha256'), 'hex');
    IF r.prev_hash <> prev OR r.hash <> h THEN RETURN r.id; END IF; prev := r.hash; END LOOP; RETURN 0; END $$;

-- cross-tenant worker functions: SECURITY DEFINER so the worker role does not need BYPASSRLS.
CREATE FUNCTION claim_job(p_worker text, p_lease_seconds int) RETURNS SETOF jobs
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE j jobs; BEGIN
  PERFORM pg_advisory_xact_lock(727002);       -- serialise claims so the per-tenant cap cannot be raced
  SELECT jb.* INTO j FROM jobs jb JOIN tenants t ON t.id = jb.tenant_id
   WHERE jb.status = 'queued' AND jb.run_after <= now()
     AND (SELECT count(*) FROM jobs r WHERE r.tenant_id = jb.tenant_id AND r.status = 'running' AND r.locked_until > now()) < t.max_concurrency
   ORDER BY jb.run_after, jb.created_at LIMIT 1 FOR UPDATE OF jb SKIP LOCKED;
  IF NOT FOUND THEN RETURN; END IF;
  UPDATE jobs SET status='running', attempts=attempts+1, locked_by=p_worker,
         locked_until = now() + make_interval(secs => p_lease_seconds), updated_at=now() WHERE id=j.id RETURNING * INTO j;
  RETURN NEXT j; END $$;
CREATE FUNCTION reap_expired_jobs() RETURNS int LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE n int; BEGIN
  WITH x AS (UPDATE jobs SET status = CASE WHEN attempts >= max_attempts THEN 'dead' ELSE 'queued' END,
        error = coalesce(error,'') || ' [lease expired]', locked_by = NULL, locked_until = NULL, updated_at = now()
      WHERE status='running' AND locked_until < now() RETURNING 1) SELECT count(*) INTO n FROM x;
  RETURN n; END $$;
CREATE FUNCTION list_tenants() RETURNS SETOF tenants LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$ SELECT * FROM tenants $$;
"""


def upgrade():
    op.execute(SQL)
    for t in TENANT_TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid) "
                   f"WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)")
    op.execute("ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY; ALTER TABLE audit_log FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY audit_read ON audit_log FOR SELECT USING (tenant_id IS NOT DISTINCT FROM nullif(current_setting('app.tenant_id', true), '')::uuid)")
    op.execute("ALTER TABLE tenants ENABLE ROW LEVEL SECURITY; ALTER TABLE tenants FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_self ON tenants FOR SELECT USING (id = nullif(current_setting('app.tenant_id', true), '')::uuid)")
    op.execute("CREATE POLICY tenant_admin_ins ON tenants FOR INSERT WITH CHECK (current_setting('app.admin', true) = 'on')")
    # grants for the application role (created by ops/bootstrap, never a superuser, no BYPASSRLS)
    op.execute("""DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='rem_app') THEN
      GRANT SELECT, INSERT, UPDATE, DELETE ON tenants, projects, findings, jobs, approvals, webhook_deliveries, tenant_secrets_ref TO rem_app;
      GRANT SELECT, INSERT ON job_events TO rem_app; GRANT SELECT ON audit_log TO rem_app;
      GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO rem_app;
      GRANT EXECUTE ON FUNCTION audit_append, audit_verify, claim_job, reap_expired_jobs, list_tenants TO rem_app;
    END IF; END $$;""")


def downgrade():
    for t in ["audit_log", "tenant_secrets_ref", "webhook_deliveries", "approvals", "job_events", "jobs", "findings", "projects", "tenants"]:
        op.execute(f"DROP TABLE IF EXISTS {t} CASCADE")
