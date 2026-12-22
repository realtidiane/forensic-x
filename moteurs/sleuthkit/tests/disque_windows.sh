#!/usr/bin/env bash
# Fabrique dans DOSSIER poste-windows.dd : un petit volume NTFS qui range deux journaux publics là
# où Windows les garde. Il faut ntfs-3g, sudo et DOSSIER/journaux.zip, téléchargé par
# moteurs/hayabusa/tests/journaux_publics.sh.
set -euo pipefail
dossier=${1:?Usage : disque_windows.sh DOSSIER}
[ ! -f "$dossier/poste-windows.dd" ] || exit 0
admin=; [ "$(id -u)" = 0 ] || admin=sudo
t=$(mktemp -d)
trap '$admin umount "$t/volume" 2>/dev/null || true; rm -rf "$t"' EXIT
mkdir "$t/volume" "$t/journaux"
unzip -jq "$dossier/journaux.zip" '*/DE_RDP_Tunneling_4624.evtx' \
  '*/DE_1102_security_log_cleared.evtx' -d "$t/journaux"
truncate -s 24M "$t/disque"
/usr/sbin/mkntfs -qFL POSTE "$t/disque" 2>/dev/null
$admin ntfs-3g "$t/disque" "$t/volume"
logs=$t/volume/Windows/System32/winevt/Logs
$admin mkdir -p "$logs" "$t/volume/Users/Awa/Documents"
$admin cp "$t/journaux/DE_RDP_Tunneling_4624.evtx" "$logs/Security.evtx"
$admin cp "$t/journaux/DE_1102_security_log_cleared.evtx" "$logs/Microsoft-Windows-Essai%4Operational.evtx"
echo "Exemple" | $admin tee "$t/volume/Users/Awa/Documents/lettre.txt" >/dev/null
$admin umount "$t/volume"
mv "$t/disque" "$dossier/poste-windows.dd"
