#!/usr/bin/env bash
# Télécharge dans DOSSIER une capture Windows 10 publiée par le projet Volatility pour ses tests :
# memoire.dmp (2 Go) et symboles/, la table de symboles qui lui correspond.
set -euo pipefail
dossier=${1:?Usage : image_publique.sh DOSSIER}
source=https://github.com/volatilityfoundation/volatility3-test-data/releases/download/v0.0.1
image=win-10_19041-2025_03.dmp.gz
symboles=symbols_win-10_19041-2025_03.zip
cd "$dossier"
[ ! -f memoire.dmp ] || exit 0
curl -fsSL --retry 3 --remote-name-all "$source/$image" "$source/$symboles"
sha256sum --quiet -c - <<FIN
b377ecd13bf40c90f59a8c41ffc8bc81166462627a7800ec82a67a73520c7f9d  $image
abd6500fba6a59c9a7c21f2c4b8a4d7edc2da417ec3161311a19a0e0beffd94e  $symboles
FIN
mkdir -p symboles/windows/ntkrnlmp.pdb
unzip -oq "$symboles" -d symboles/windows/ntkrnlmp.pdb
gunzip -c "$image" >memoire.partiel
mv memoire.partiel memoire.dmp
