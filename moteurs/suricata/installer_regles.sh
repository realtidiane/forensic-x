#!/bin/sh
# Télécharge les règles Emerging Threats Open (licence BSD) dans DOSSIER, avec leur date.
# Elles changent chaque jour et ne sont donc pas figées : leur empreinte est dans chaque manifeste.
set -eu
dossier=${1:?Usage : installer_regles.sh DOSSIER}
mkdir -p "$dossier"
curl -fsSL --retry 3 -o /tmp/regles.tar.gz \
  https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz
tar -xzf /tmp/regles.tar.gz -C "$dossier" --strip-components=1
rm /tmp/regles.tar.gz
cat "$dossier"/emerging-*.rules >"$dossier/toutes.rules"
[ "$(grep -c '^alert' "$dossier/toutes.rules")" -gt 10000 ]
date -u +%F >"$dossier/DATE"
