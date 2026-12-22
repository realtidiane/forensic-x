#!/usr/bin/env bash
# Télécharge dans DOSSIER quelques captures que le projet Zeek publie pour ses propres tests
# (licence BSD). La version est fixée par son numéro de commit, et chaque fichier par son empreinte.
set -euo pipefail
dossier=${1:?Usage : captures_publiques.sh DOSSIER}
source=https://raw.githubusercontent.com/zeek/zeek/98e0626d6dd9cc2169adce66628d49f88e523cc5/testing/btest/Traces
mkdir -p "$dossier"
while read -r empreinte chemin; do
  fichier=$dossier/$(basename "$chemin")
  [ -f "$fichier" ] || curl -fsSL --retry 3 -o "$fichier" "$source/$chemin"
  echo "$empreinte  $fichier" | sha256sum -c --quiet
done <<'FIN'
5c90bbcbe4fb2d41f7e7bb146558fbefb45f25942f279e276256734eac5ac9f0 http/cooper-grill-dvwa.pcapng
11d2ce14fcb893f3ca6d77a02344fdb1d087b1546b53fffb64b836943a1113b6 wikipedia.pcap
db39186852a33f676c9cb6ea2841d5f70776ea54185754a80c73e57c40d96994 http/bro.org.pcap
ff44d3567d2583bd17c1a6fdd765049b082c800f671481a4d01bdf70721654eb rdp/rdp-to-ssl.pcap
5a6f5dda41a9af217f22660ed64343607a0dd8902a2f1dc65f51765361124b33 smb/smb2readwrite.pcap
4546b3be53452c2e5fcb219b93553b271be00d355e74f43b66298ac3027de5af smtp-attachment-msg.pcap
FIN
