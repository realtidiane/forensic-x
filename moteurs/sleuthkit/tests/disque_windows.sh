#!/usr/bin/env bash
# Fabrique dans DOSSIER poste-windows.dd : un petit volume NTFS qui range deux journaux publics là
# où Windows les garde. Il faut ntfs-3g, sudo et DOSSIER/journaux.zip, téléchargé par
# moteurs/hayabusa/tests/journaux_publics.sh. Le volume reçoit aussi un journal des changements fictif :
# un fichier Secret.zip créé, renommé puis effacé. Une tâche planifiée, un historique d'Edge et un
# registre, fictifs eux aussi, complètent le tout, avec le journal d'un serveur web.
set -euo pipefail
dossier=${1:?Usage : disque_windows.sh DOSSIER}
[ ! -f "$dossier/poste-windows.dd" ] || exit 0
admin=; [ "$(id -u)" = 0 ] || admin=sudo
t=$(mktemp -d)
trap '$admin umount "$t/volume" 2>/dev/null || true; rm -rf "$t"' EXIT
mkdir "$t/volume" "$t/journaux" "$t/ruches"
python3 -I "$(dirname "$0")/ruches.py" "$t/ruches"
unzip -jq "$dossier/journaux.zip" '*/DE_RDP_Tunneling_4624.evtx' \
  '*/DE_1102_security_log_cleared.evtx' -d "$t/journaux"
truncate -s 24M "$t/disque"
/usr/sbin/mkntfs -qFL POSTE "$t/disque" 2>/dev/null
$admin ntfs-3g "$t/disque" "$t/volume"
logs=$t/volume/Windows/System32/winevt/Logs
$admin mkdir -p "$logs" "$t/volume/Users/Awa/Documents"
$admin cp "$t/journaux/DE_RDP_Tunneling_4624.evtx" "$logs/Security.evtx"
$admin cp "$t/journaux/DE_1102_security_log_cleared.evtx" "$logs/Microsoft-Windows-Essai%4Operational.evtx"
taches=$t/volume/Windows/System32/Tasks
edge="$t/volume/Users/Awa/AppData/Local/Microsoft/Edge/User Data/Default"
$admin mkdir -p "$taches" "$edge"
python3 -I - "$t/tache" "$t/historique" <<'FIN'
import pathlib, sqlite3, sys

pathlib.Path(sys.argv[1]).write_bytes("""<?xml version="1.0" encoding="UTF-16"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger /></Triggers>
  <Principals><Principal><UserId>awa</UserId></Principal></Principals>
  <Actions><Exec><Command>C:\\Users\\Awa\\copie.exe</Command><Arguments>-tout</Arguments></Exec></Actions>
</Task>""".encode("utf-16"))
c = sqlite3.connect(sys.argv[2])
c.executescript("""
CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER);
CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);
CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER,
  received_bytes INTEGER, total_bytes INTEGER, tab_url TEXT);
CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url TEXT);
INSERT INTO urls VALUES (1, 'https://exemple.test/outils', 'Outils de copie', 1);
INSERT INTO visits VALUES (1, 1, 13244956424000000);
INSERT INTO downloads VALUES (1, 'C:\\Users\\Awa\\copie.exe', 13244956430000000, 2048, 2048, '');
INSERT INTO downloads_url_chains VALUES (1, 0, 'https://exemple.test/copie.exe');
""")
c.close()
FIN
$admin cp "$t/tache" "$taches/Copie du soir"
$admin cp "$t/historique" "$edge/History"
config=$t/volume/Windows/System32/config
$admin mkdir -p "$config"
$admin cp "$t"/ruches/S* "$config/"
$admin cp "$t/ruches/NTUSER.DAT" "$t/volume/Users/Awa/"
printf 'MZ programme fictif' | $admin tee "$t/volume/Users/Awa/copie.exe" >/dev/null
head -c 4096 /dev/zero | $admin tee "$t/volume/Users/Awa/zeros.exe" >/dev/null
echo "Exemple" | $admin tee "$t/volume/Users/Awa/Documents/lettre.txt" >/dev/null
web=$t/volume/xampp/apache/logs
$admin mkdir -p "$web"
$admin tee "$web/access.log" >/dev/null <<'FIN'
10.0.0.8 - - [19/Sep/2020:04:20:00 +0200] "GET / HTTP/1.1" 200 512 "-" "Mozilla/5.0"
10.0.0.5 - - [19/Sep/2020:04:21:07 +0200] "GET /article.php?id=1%20UNION%20SELECT%201 HTTP/1.1" 200 90 "-" "sqlmap/1.8"
10.0.0.5 - awa [19/Sep/2020:04:24:30 +0200] "POST /uploads/porte.php HTTP/1.1" 200 17 "-" "Mozilla/5.0"
FIN
numero=$(stat -c %i "$t/volume/Users/Awa/Documents")
$admin umount "$t/volume"
# Linux ne tient pas ce journal et refuse d'en créer un. Il s'écrit donc à côté d'un fichier système
# dont le nom a la même longueur, puis ce fichier prend le nom attendu.
$admin ntfs-3g -o streams_interface=windows,show_sys_files "$t/disque" "$t/volume"
python3 -I - "$numero" <<'FIN' | $admin tee "$t/volume/\$Extend/\$Reparse:\$J" >/dev/null
import struct, sys

parent, fin, heure = int(sys.argv[1]) | 1 << 48, 0x80000000, 1600482824
journal = b""
for apres, raisons, nom in (
    (0, 0x100, "Secret.zip"), (1, 0x102 | fin, "Secret.zip"), (9, 0x1000, "Secret.zip"),
    (9, 0x2000 | fin, "été.zip"), (60, 0x200 | fin, "été.zip"),
):
    lettres = nom.encode("utf-16-le")
    taille = (60 + len(lettres) + 7) // 8 * 8
    journal += struct.pack(
        "<IHHQQQQIIIIHH", taille, 2, 0, 900 | 3 << 48, parent, len(journal),
        (heure + apres + 11_644_473_600) * 10**7, raisons, 0, 0, 32, len(lettres), 60,
    ) + lettres.ljust(taille - 60, b"\0")
sys.stdout.buffer.write(journal.ljust(4096, b"\0"))
FIN
$admin umount "$t/volume"
python3 -I - "$t/disque" <<'FIN'
import pathlib, sys

disque = pathlib.Path(sys.argv[1])
ancien, nouveau = ("$Reparse".encode("utf-16-le"), "$UsnJrnl".encode("utf-16-le"))
contenu = disque.read_bytes()
assert contenu.count(ancien) == 2
disque.write_bytes(contenu.replace(ancien, nouveau))
FIN
mv "$t/disque" "$dossier/poste-windows.dd"
