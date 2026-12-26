#!/bin/sh
# construire.sh DOSSIER_KEYCLOAK SORTIE.jar : compile avec les bibliothèques de la version installée.
# Rien n'est téléchargé. Si une mise à jour de Keycloak change ce que ce module utilise, cela échoue ici.
set -eu
cd "$(dirname "$0")"
classes=$(mktemp -d)
javac --release 21 -Xlint:all,-classfile,-processing,-serial,-path -Werror -encoding UTF-8 -proc:none \
    -cp "$(printf '%s:' "$1"/lib/lib/main/*.jar "$1"/lib/lib/boot/*.jar)" -d "$classes" src/forensicx/comptes/*.java
jar --create --file "$2" -C "$classes" . -C ressources .
rm -r "$classes"
