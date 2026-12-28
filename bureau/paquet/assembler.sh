#!/bin/bash
# Assemble l'installeur, depuis le dossier bureau/ : assembler.sh SORTIE [PLATEFORME], où PLATEFORME remplace la vraie
# plateforme par une fausse et donne la version d'essai (README.md, « Essais »).
set -euo pipefail
sortie=$1 essai=${2:-}
version=$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' ForensicX.csproj)
contenu=$sortie/contenu
rm -rf "$contenu"; mkdir -p "$contenu"
dotnet build -c Release -o "$contenu" ${essai:+-p:Essai=true} ForensicX.csproj
paquet/plateforme.sh "$contenu/plateforme" "$essai"
cp paquet/forensicx.cmd "$contenu/"
cp -r "${MOTEUR:-/moteur}" "$contenu/moteur" # construit par le Dockerfile
cp moteur/forensicx-moteur "$contenu/moteur/"

[ -n "$essai" ] || makensis -V2 -WX "-DVERSION=$version" "-DCONTENU=$contenu" \
    "-DSORTIE=$sortie/FORENSIC-X-$version-installation.exe" installeur.nsi
