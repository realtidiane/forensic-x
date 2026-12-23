#!/usr/bin/env bash
# Compare le conteneur, sans réseau, à capa lancé seul sur un programme public et honnête.
# Il faut : docker, python3, curl. DOSSIER garde les téléchargements.
set -euo pipefail
cd "$(dirname "$0")/.."
T=${DOSSIER:-$(mktemp -d)}
NOM=forensicx-essai-programme-$$
trap 'docker rm -f $NOM >/dev/null 2>&1 || true; [ -n "${DOSSIER:-}" ] || rm -rf "$T"' EXIT
mkdir -p "$T"/{copies,demandes,resultats,direct}
# Le lanceur Windows de distlib, licence PSF.
[ -f "$T/distlib.whl" ] || curl -fsSL --retry 3 -o "$T/distlib.whl" \
  https://files.pythonhosted.org/packages/1d/d5/c1a09b870fda9602ec8fd697dbf9db64c326221326739df18e40dc3c8e25/distlib-0.4.5-py2.py3-none-any.whl
echo "5ecb9de421959c555a9c322614685c4584c5875030047663ae54042ffca80a61  $T/distlib.whl" | sha256sum -c --quiet
python3 -I - "$T" <<'FIN'
import sys, zipfile
from pathlib import Path

dossier = Path(sys.argv[1])
programme = zipfile.ZipFile(dossier / "distlib.whl").read("distlib/t64.exe")
(dossier / "direct" / "t64.exe").write_bytes(programme)
# Trois réglages de Windows, sans danger, qu'une règle publique cherche ensemble.
texte = r"Software\Microsoft\Windows\Currentversion\Internet Settings ProxyEnable ProxyServer"
with zipfile.ZipFile(dossier / "copies" / "lot.zip", "w") as z:
    for nom, contenu in (("t64.exe", programme), ("texte.txt", texte)):
        z.writestr(zipfile.ZipInfo(nom), contenu)
FIN
docker build -q -t forensicx-moteur-programme .

demarrer() {
  docker run --user "$(id -u):$(id -g)" --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --memory 4g --cpus 2 --pids-limit 64 --tmpfs /tmp:size=64m "$@"
}
demarrer --rm -v "$T/direct:/direct:ro" forensicx-moteur-programme \
  capa -q -j -r /opt/regles/capa -s /opt/regles/bibliotheques /direct/t64.exe >"$T/direct/capa.json"
demarrer -d --name $NOM -v "$T/copies:/copies:ro" -v "$T/demandes:/demandes:ro" \
  -v "$T/resultats:/resultats" forensicx-moteur-programme >/dev/null
id=$(cat /proc/sys/kernel/random/uuid)
printf '{"version": 1, "fichier": "lot.zip", "sha256": "%s"}' \
  "$(sha256sum "$T/copies/lot.zip" | cut -d' ' -f1)" >"$T/demandes/$id.partiel"
mv "$T/demandes/$id.partiel" "$T/demandes/$id.json"
etat=$T/resultats/$id/etat.json
for _ in $(seq 150); do
  [ ! -f "$etat" ] || grep -q '"etat": "en_cours"' "$etat" || break
  sleep 2
done
grep -q '"etat": "terminee"' "$etat" || { cat "$etat"; docker logs $NOM >&2; exit 1; }
cat "$etat"
python3 -I tests/comparer.py "$T/resultats/$id" "$T/direct/capa.json" "$T/copies/lot.zip"
[ "$(docker exec $NOM ls /sys/class/net)" = lo ]
echo "== Essai réussi"
