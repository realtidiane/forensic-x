#!/usr/bin/env bash
# Télécharge dans DOSSIER les 599 journaux d'attaques publiés pour essayer Hayabusa :
# journaux.zip, l'archive telle que la rend GitHub.
set -euo pipefail
dossier=${1:?Usage : journaux_publics.sh DOSSIER}
version=0845333ecb4afcf64c55c6e10946383f168f308c
[ ! -f "$dossier/journaux.zip" ] || exit 0
curl -fsSL --retry 3 -o "$dossier/journaux.partiel" \
  "https://codeload.github.com/Yamato-Security/hayabusa-sample-evtx/zip/$version"
mv "$dossier/journaux.partiel" "$dossier/journaux.zip"
