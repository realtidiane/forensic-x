#!/usr/bin/env bash
# Compare le conteneur, sans réseau, à The Sleuth Kit lancé seul sur des images publiques.
# Il faut : docker, python3, curl, unzip, ewfacquirestream (paquet ewf-tools),
# ntfs-3g et sudo.
# DOSSIER garde les téléchargements.
set -euo pipefail
cd "$(dirname "$0")/.."
T=${DOSSIER:-$(mktemp -d)}
NOM=forensicx-essai-sleuthkit-$$
trap 'docker rm -f $NOM >/dev/null 2>&1 || true; [ -n "${DOSSIER:-}" ] || rm -rf "$T"' EXIT
mkdir -p "$T"/{copies,demandes,resultats,direct}
./tests/images_publiques.sh "$T/copies"
[ -f "$T/copies/ntfs.E01" ] ||
  ewfacquirestream -q -t "$T/copies/ntfs" <"$T/copies/7-ntfs-undel.dd" >/dev/null
../hayabusa/tests/journaux_publics.sh "$T"
./tests/disque_windows.sh "$T"
cp "$T/poste-windows.dd" "$T/copies/"
docker build -q -t forensicx-moteur-sleuthkit .
avant=$(sha256sum "$T"/copies/*)

demarrer() {
  docker run --user "$(id -u):$(id -g)" --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --memory 4g --cpus 2 --pids-limit 64 --tmpfs /tmp:size=64m "$@"
}
seul() { demarrer --rm -v "$T/copies:/copies:ro" forensicx-moteur-sleuthkit "$@"; }
demarrer -d --name $NOM -v "$T/copies:/copies:ro" -v "$T/demandes:/demandes:ro" \
  -v "$T/resultats:/resultats" forensicx-moteur-sleuthkit >/dev/null

for image in "$T"/copies/*; do
  nom=$(basename "$image")
  echo "== $nom"
  mkdir -p "$T/direct/$nom"
  # Les partitions, lues par mmls seul. Aucune : l'image est un seul volume.
  debuts=$(seul mmls -aM "/copies/$nom" 2>/dev/null | awk '$1 ~ /^[0-9]+:$/ {print $3 + 0}' || true)
  for debut in ${debuts:-0}; do
    seul fls -r -m / -o "$debut" "/copies/$nom" >"$T/direct/$nom/$debut.body"
  done
  id=$(cat /proc/sys/kernel/random/uuid)
  printf '{"version": 1, "fichier": "%s", "sha256": "%s"}' "$nom" \
    "$(sha256sum "$image" | cut -d' ' -f1)" >"$T/demandes/$id.partiel"
  mv "$T/demandes/$id.partiel" "$T/demandes/$id.json"
  etat=$T/resultats/$id/etat.json
  for _ in $(seq 60); do
    [ ! -f "$etat" ] || grep -q '"etat": "en_cours"' "$etat" || break
    sleep 1
  done
  grep -q '"etat": "terminee"' "$etat" || { cat "$etat"; docker logs $NOM >&2; exit 1; }
  grep '"message"' "$etat"
  python3 -I tests/comparer.py "$T/resultats/$id" "$T/direct/$nom"
  [ "$nom" != poste-windows.dd ] || poste=$T/resultats/$id
done
python3 -I - "$poste/bruts/journaux-windows.zip" "$T/journaux.zip" <<'FIN'
import sys, zipfile
extraits, publics = (zipfile.ZipFile(x) for x in sys.argv[1:])
attendus = {
    "volume-0/Security.evtx": "DE_RDP_Tunneling_4624.evtx",
    "volume-0/Microsoft-Windows-Essai%4Operational.evtx": "DE_1102_security_log_cleared.evtx",
}
assert set(extraits.namelist()) == set(attendus), extraits.namelist()
for nom, origine in attendus.items():
    (membre,) = [m for m in publics.namelist() if m.endswith("/" + origine)]
    assert extraits.read(nom) == publics.read(membre), nom
print("Journaux Windows extraits, identiques à ceux déposés sur le disque.")
FIN
python3 -I - "$poste/bruts/journaux-web.zip" <<'FIN'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    (nom,) = z.namelist()
    assert nom == "volume-0/xampp_apache_logs_access.log", nom
    assert z.read(nom).count(b"\n") == 3
print("Journal du serveur web extrait.")
FIN
python3 -I - "$poste/constats.jsonl" <<'FIN'
import json, sys
lus = [json.loads(x) for x in open(sys.argv[1], encoding="utf-8")]
lus = [(c["type_date"], c["date"][11:19], c["donnees"]["ancien_nom"], c["donnees"]["nom"],
        c["donnees"]["dossier"]) for c in lus if c["type"] == "changement_fichier"]
ici = "/Users/Awa/Documents"
assert lus == [
    ("creation", "02:33:44", None, "Secret.zip", ici),
    ("renommage", "02:33:53", "Secret.zip", "été.zip", ici),
    ("effacement", "02:34:44", None, "été.zip", ici),
], lus
print("Journal des changements lu : un fichier créé, renommé, effacé.")
FIN
python3 -I - "$poste/constats.jsonl" <<'FIN'
import json, sys
lus = [json.loads(x) for x in open(sys.argv[1], encoding="utf-8")]
lus = {c["type"]: (c["date"], c["donnees"]) for c in lus}
_, tache = lus["tache_planifiee"]
assert (tache["nom"], tache["arguments"]) == ("Copie du soir", "-tout"), tache
date, visite = lus["visite_web"]
assert (date[:19], visite["utilisateur"]) == ("2020-09-19T02:33:44", "Awa"), (date, visite)
assert lus["telechargement_web"][1]["adresse"] == "https://exemple.test/copie.exe"
print("Tâche planifiée et historique d'Edge lus.")
FIN
python3 -I - "$poste/constats.jsonl" <<'FIN'
import hashlib, json, sys
lus = [json.loads(x) for x in open(sys.argv[1], encoding="utf-8")]
lus = {c["donnees"]["chemin"]: c["donnees"].get("sha256") for c in lus if c["type"] == "fichier_disque"}
assert lus["/Users/Awa/copie.exe"] == hashlib.sha256(b"MZ programme fictif").hexdigest(), lus
assert lus["/Users/Awa/zeros.exe"] is lus["/Users/Awa/Documents/lettre.txt"] is None
print("Programme identifié par son empreinte.")
FIN
python3 -I - "$poste/constats.jsonl" <<'FIN'
import json, sys
lus = [json.loads(x) for x in open(sys.argv[1], encoding="utf-8")]
reglages = {c["donnees"]["nom"]: c["donnees"]["valeur"] for c in lus if c["type"] == "reglage_windows"}
lus = {c["type"]: (c["date"], c["donnees"]) for c in lus}
copie, quand = r"C:\Users\Awa\copie.exe", "2020-09-19T02:34:20"
date, lance = lus["execution_programme"]
assert (date[:19], lance["programme"], lance["nombre"], lance["utilisateur"]) == (quand, copie, 3, "Awa")
assert lus["demarrage_automatique"][1]["commande"] == lus["service_windows"][1]["commande"] == copie
date, compte = lus["compte_windows"]
assert (compte["nom"], compte["administrateur"], compte["derniere_connexion"][:19]) == ("awa", True, quand)
assert lus["peripherique_usb"][0][:19] == quand
assert lus["saisie_windows"][1]["valeur"] == r"\\10.0.0.5\c$"
assert (reglages["Version de Windows"], reglages["Nom de l'ordinateur"]) == ("Windows fictif", "PC01")
print("Registre de Windows lu : sept sortes de faits.")
FIN
# Le même fichier, demandé seul au moteur d'extraction.
docker rm -f $NOM >/dev/null
demarrer -d --name $NOM -v "$T/copies:/copies:ro" -v "$T/demandes:/demandes:ro" \
  -v "$T/resultats:/resultats" forensicx-moteur-sleuthkit \
  python3 -c "from moteur_sleuthkit.fichier import principal; principal()" >/dev/null
id=$(cat /proc/sys/kernel/random/uuid)
python3 -I - "$poste" "$T/demandes/$id" <<'FIN'
import json, os, sys
lus = (json.loads(x) for x in open(f"{sys.argv[1]}/constats.jsonl", encoding="utf-8"))
(d,) = [c["donnees"] for c in lus
        if c["type"] == "fichier_disque" and c["donnees"]["chemin"] == "/Users/Awa/copie.exe"]
sha256 = json.load(open(f"{sys.argv[1]}/manifeste.json", encoding="utf-8"))["sha256_entree"]
champs = ("chemin", "entree", "partition", "octets", "efface")
with open(f"{sys.argv[2]}.partiel", "w") as f:
    json.dump({"version": 1, "fichier": "poste-windows.dd", "sha256": sha256,
               "precisions": {nom: d[nom] for nom in champs}}, f)
os.rename(f"{sys.argv[2]}.partiel", f"{sys.argv[2]}.json")
FIN
etat=$T/resultats/$id/etat.json
for _ in $(seq 60); do
  [ ! -f "$etat" ] || grep -q '"etat": "en_cours"' "$etat" || break
  sleep 1
done
grep -q '"etat": "terminee"' "$etat" || { cat "$etat"; docker logs $NOM >&2; exit 1; }
python3 -I - "$T/resultats/$id/bruts/fichier-extrait.zip" <<'FIN'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    assert z.namelist() == ["copie.exe"] and z.read("copie.exe") == b"MZ programme fictif"
print("Fichier choisi, extrait à l'identique.")
FIN
# La base d'Internet Explorer que le projet Plaso publie pour ses propres essais.
curl -fsSL --retry 3 -o "$T/WebCacheV01.dat" \
  https://raw.githubusercontent.com/log2timeline/plaso/20261027/test_data/WebCacheV01.dat
echo "2713e7ff413c69659442c5dcb0f23f41230fa76bf760b8aeac0ffd430d10c83e  $T/WebCacheV01.dat" |
  sha256sum --quiet -c -
docker run --rm --network none -v "$T/WebCacheV01.dat:/base:ro" forensicx-moteur-sleuthkit python3 -c '
from pathlib import Path
from moteur_sleuthkit.traces import lire_windows
lues = list(lire_windows(Path("/base")))
premiere = ("2014-05-12T07:31:06.125292+00:00", "http://code.google.com/p/libyal/wiki/Overview")
assert len(lues) == 88 and (lues[0][1], lues[0][2]["adresse"]) == premiere, lues
# Deux adresses très longues sont rangées à part dans la base.
assert all(":" in v["adresse"] for _, _, v in lues), lues
print("Base d Internet Explorer lue : 88 visites.")'
# Le registre d'un vrai Windows 7, du même projet.
curl -fsSL --retry 3 -o "$T/NTUSER.DAT" \
  https://raw.githubusercontent.com/log2timeline/plaso/20261027/test_data/NTUSER-WIN7.DAT
echo "672abb15ae62fa8c002c5ee0a730cf83cd5f40706d5ffdec8f1179cf47a0bd03  $T/NTUSER.DAT" | sha256sum --quiet -c -
docker run --rm --network none -v "$T/NTUSER.DAT:/ruche:ro" forensicx-moteur-sleuthkit python3 -c '
import io
from moteur_sleuthkit.registre import Ruche, lire_compte
lues = list(lire_compte("a")(Ruche("/ruche", "/ruche", io.StringIO(), 0), {}))
lances = {d["programme"]: (date, d["nombre"]) for genre, date, _, d, _ in lues if genre == "execution_programme"}
attendu = ("2010-11-10T07:49:37.078067+00:00", 12)
assert len(lances) == 62 and lances[r"C:\Windows\System32\calc.exe"] == attendu, lances
print("Registre d un vrai Windows 7 lu : 62 programmes lancés.")'
[ "$(sha256sum "$T"/copies/*)" = "$avant" ]
echo "Images inchangées."
[ "$(docker exec $NOM ls /sys/class/net)" = lo ]
echo "== Essai réussi"
