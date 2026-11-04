#!/bin/sh
# Runs once on first start of the compose Postgres; passwords come from docker secrets, not from this repo.
set -e
OWNER_PW=$(cat /run/secrets/pg_owner_password); APP_PW=$(cat /run/secrets/pg_app_password)
psql -v ON_ERROR_STOP=1 -U postgres -d postgres -v owner_pw="$OWNER_PW" -v app_pw="$APP_PW" <<'SQL'
CREATE ROLE rem_owner LOGIN BYPASSRLS PASSWORD :'owner_pw';
CREATE ROLE rem_app LOGIN NOBYPASSRLS NOSUPERUSER PASSWORD :'app_pw';
GRANT ALL ON SCHEMA public TO rem_owner;
ALTER DATABASE postgres OWNER TO rem_owner;
SQL
