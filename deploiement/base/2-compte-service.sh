#!/bin/bash
# Le registre se connecte avec un compte limité : il ne peut ni modifier ni vider le journal.
set -euo pipefail
psql -v ON_ERROR_STOP=1 -v mdp="$(cat /run/secrets/base_registre_service)" \
    -U "$POSTGRES_USER" -d "$POSTGRES_DB" <<'SQL'
CREATE ROLE registre_service LOGIN PASSWORD :'mdp' IN ROLE registre_application;
SQL
