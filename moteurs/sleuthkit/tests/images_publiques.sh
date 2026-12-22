#!/usr/bin/env bash
# Télécharge dans DOSSIER trois petites images de disque publiées pour essayer les outils d'analyse
# (Digital Forensics Tool Testing, Brian Carrier, licence GPL). Chaque archive a son empreinte.
set -euo pipefail
dossier=${1:?Usage : images_publiques.sh DOSSIER}
source=https://sourceforge.net/projects/dftt/files/Test%20Images
mkdir -p "$dossier"
archives=$(mktemp -d)
trap 'rm -rf "$archives"' EXIT
while read -r empreinte image chemin; do
  [ ! -f "$dossier/$(basename "$image")" ] || continue
  curl -fsSL --retry 5 --retry-all-errors -o "$archives/image.zip" "$source/$chemin/download"
  echo "$empreinte  $archives/image.zip" | sha256sum -c --quiet
  unzip -jqo "$archives/image.zip" "$image" -d "$dossier"
done <<'FIN'
771cc763798ed23d85f6362de4adff503bf83c33c56c5ac8dea689a3996c8ce3 1-extend-part/ext-part-test-2.dd 1_%20Extended%20Partition/1-extend-part.zip
75886edee473a9e4a6e9bc2386ec9ba3f3fa926b9b29d57ff78204e3d33709e5 6-undel-fat/6-fat-undel.dd 6_%20FAT%20File%20Recovery%20%231/6-undel-fat.zip
be2a85eb4e4e210d0c974254483d5ecacd4ea23f1e19f2110249ba306f72b5b7 7-undel-ntfs/7-ntfs-undel.dd 7_%20NTFS%20File%20Recovery%20%28and%20Leap%20Year%29%20%231/7-undel-ntfs.zip
FIN
