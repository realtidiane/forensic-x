#!/usr/bin/env bash
# Télécharge dans DOSSIER les règles de capa et de YARA, à des versions et des empreintes fixées.
set -euo pipefail
dossier=${1:?Usage : installer_regles.sh DOSSIER}
mkdir -p "$dossier"/{capa,bibliotheques}
cd "$dossier"
prendre() {
  curl -fsSL --retry 3 -o "$1" "$2"
  echo "$3  $1" | sha256sum -c --quiet
}
prendre capa.tgz https://codeload.github.com/mandiant/capa-rules/tar.gz/refs/tags/v10.0.0 \
  3d14dbdaf5b71731e42395ed5fa4d287418e6a2e5d6b0a348c7fd9fbe1699611
prendre outil.tgz https://codeload.github.com/mandiant/capa/tar.gz/refs/tags/v10.0.0 \
  d3f6006ad61e6591896f524566c191eca89c6220611969e1bd485bd9a1098180
# YARA Forge réunit des règles publiques relues. Chacune garde son auteur et sa licence.
prendre yara.zip https://github.com/YARAHQ/yara-forge/releases/download/20261220/yara-forge-rules-extended.zip \
  da53c3fc8441e2a0b265290f868141df70aaa937053c3f3afa2b6a065a5267e7
tar xzf capa.tgz -C capa --strip-components 1
# Ces signatures reconnaissent le code des bibliothèques courantes, à ne pas décrire.
tar xzf outil.tgz -C bibliotheques --strip-components 2 --wildcards '*/sigs/*.sig'
python3 -c 'import sys, zipfile; z = zipfile.ZipFile("yara.zip")
open("regles.yar", "wb").write(z.read("packages/extended/yara-rules-extended.yar"))'
rm capa.tgz outil.tgz yara.zip
