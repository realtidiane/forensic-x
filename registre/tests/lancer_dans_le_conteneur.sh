#!/bin/sh
set -eu
PATH=$(pg_config --bindir 2>/dev/null || echo /usr/lib/postgresql/*/bin):$PATH
donnees=$(mktemp -d)
initdb -D "$donnees" -U postgres -A trust -E UTF8 --locale=C.UTF-8 --no-sync >/dev/null
pg_ctl -D "$donnees" -o "-k /tmp -c listen_addresses=" -l /tmp/postgres.log -w start >/dev/null
export FORENSICX_TEST_BASE="host=/tmp user=postgres dbname=postgres"
. /etc/os-release
echo "$PRETTY_NAME, $(python3 --version), $(postgres --version)"
.venv/bin/python -m pytest -q
