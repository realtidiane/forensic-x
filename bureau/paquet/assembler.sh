#!/bin/bash
# Assemble l'installeur, depuis le dossier bureau/ : assembler.sh SORTIE [PLATEFORME], où PLATEFORME remplace la vraie
# plateforme par une fausse et donne la version d'essai (README.md, « Essais »).
set -euo pipefail
sortie=$1 essai=${2:-}
version=$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' ForensicX.csproj)
contenu=$sortie/contenu
rm -rf "$contenu"; mkdir -p "$contenu/plateforme"
dotnet build -c Release -o "$contenu" ${essai:+-p:Essai=true} ForensicX.csproj
cp paquet/Dockerfile paquet/outil.py "$contenu/plateforme/"
cp paquet/forensicx.cmd "$contenu/"
cp -r "${MOTEUR:-/moteur}" "$contenu/moteur" # construit par le Dockerfile
cp moteur/forensicx-moteur "$contenu/moteur/"
echo "$version" > "$contenu/plateforme/version"

if [ -n "$essai" ]; then
    source=(-C "$essai" .)
else
    source=(-C .. registre noyau administration moteurs interface deploiement)
fi
# Les droits sont fixés ici : le code est lisible par tous, comme dans le dépôt.
tar -czf "$contenu/plateforme/plateforme.tar.gz" --sort=name --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX \
    --exclude-vcs --exclude-from=<(printf '%s\n' prive donnees .env node_modules dist __pycache__ .venv '*.cle' '*.pem') \
    --transform 's,^\(\./\)\?,forensic-x/,' "${source[@]}"
if tar -tzf "$contenu/plateforme/plateforme.tar.gz" | grep -E '(^|/)(prive|\.env)(/|$)|\.(cle|pem)$'; then
    echo "Une clé ou un réglage de ce PC allait entrer dans l'installeur." >&2
    exit 1
fi
[ -n "$essai" ] || makensis -V2 -WX "-DVERSION=$version" "-DCONTENU=$contenu" \
    "-DSORTIE=$sortie/FORENSIC-X-$version-installation.exe" installeur.nsi
