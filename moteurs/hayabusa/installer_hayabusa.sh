#!/bin/sh
# Installe dans DOSSIER la version d'Hayabusa choisie, avec ses règles, sans la modifier.
set -eu
dossier=${1:?Usage : installer_hayabusa.sh DOSSIER}
version=4.5.2
case $(uname -m) in
aarch64) puce=aarch64 empreinte=63aa7d3d3777077c869a88c6fa91412caf035cd838d5ff6dfa9442d490b05fdc ;; # Mac à puce Apple
*) puce=x64 empreinte=cc9c2e6fd45157f471ba5b79863f0e1981457ee965b1ce99273d46bf88b01274 ;;
esac
mkdir -p "$dossier"
cd "$dossier"
curl -fsSL --retry 3 -o h.zip \
  "https://github.com/Yamato-Security/hayabusa/releases/download/v$version/hayabusa-$version-lin-$puce-musl.zip"
echo "$empreinte  h.zip" | sha256sum --quiet -c -
unzip -q h.zip
rm h.zip
mv "hayabusa-$version-lin-$puce-musl" hayabusa
chmod 755 hayabusa
echo "$version" >VERSION
