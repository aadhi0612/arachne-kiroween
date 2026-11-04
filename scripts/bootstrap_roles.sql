-- Run once as a database admin. Passwords are supplied by the operator (psql -v), never stored in the repo.
--   psql -v owner_pw="$(cat owner.pw)" -v app_pw="$(cat app.pw)" -f scripts/bootstrap_roles.sql
-- rem_owner: runs migrations, owns tables, BYPASSRLS (needed so SECURITY DEFINER queue/audit functions see all tenants).
-- rem_app:   used by API/worker/MCP. Non-superuser, NO BYPASSRLS, so row-level security isolates tenants.
CREATE ROLE rem_owner LOGIN BYPASSRLS PASSWORD :'owner_pw';
CREATE ROLE rem_app   LOGIN NOBYPASSRLS NOSUPERUSER PASSWORD :'app_pw';
