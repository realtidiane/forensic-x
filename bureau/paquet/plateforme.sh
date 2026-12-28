#!/bin/bash
# Prépare le dossier de la plateforme que l'application installe, depuis bureau/ : plateforme.sh DOSSIER [PLATEFORME].
set -euo pipefail
dossier=$1 essai=${2:-}
mkdir -p "$dossier"
cp paquet/Dockerfile paquet/outil.py "$dossier/"
sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' ForensicX.csproj > "$dossier/version"

if [ -n "$essai" ]; then
    source=(-C "$essai" .)
else
    source=(-C .. registre noyau administration moteurs interface deploiement)
fi
# Les droits sont fixés ici : le code est lisible par tous, comme dans le dépôt.
tar -czf "$dossier/plateforme.tar.gz" --sort=name --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX \
    --exclude-vcs --exclude-from=<(printf '%s\n' prive donnees .env node_modules dist __pycache__ .venv '*.cle' '*.pem') \
    --transform 's,^\(\./\)\?,forensic-x/,' "${source[@]}"
if tar -tzf "$dossier/plateforme.tar.gz" | grep -E '(^|/)(prive|\.env)(/|$)|\.(cle|pem)$'; then
    echo "Une clé ou un réglage de ce PC allait entrer dans l'installeur." >&2
    exit 1
fi
