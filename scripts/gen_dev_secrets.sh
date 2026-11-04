#!/bin/sh
# Generates random LOCAL DEV secrets into ./.secrets (gitignored). Nothing here is reusable outside this laptop.
set -e
d=.secrets; mkdir -p $d; umask 077
r() { head -c 24 /dev/urandom | base64 | tr -d '/+=\n'; }
[ -f $d/pg_owner_password ] || r > $d/pg_owner_password
[ -f $d/pg_app_password ]   || r > $d/pg_app_password
[ -f $d/dev_idp_client_secret ] || r > $d/dev_idp_client_secret
printf 'postgresql+psycopg://rem_owner:%s@postgres:5432/postgres' "$(cat $d/pg_owner_password)" > $d/database_owner_url
printf 'postgresql+psycopg://rem_app:%s@postgres:5432/postgres' "$(cat $d/pg_app_password)" > $d/database_url
echo "dev secrets in $d"
