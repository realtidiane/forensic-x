#!/usr/bin/env bash
# Compare le conteneur, sans réseau, à Hayabusa lancé seul sur des journaux publics.
# Il faut : docker, python3, curl, unzip, 1 Go libre. DOSSIER garde les téléchargements.
set -euo pipefail
cd "$(dirname "$0")/.."
T=${DOSSIER:-$(mktemp -d)}
NOM=forensicx-essai-hayabusa-$$
trap 'docker rm -f $NOM >/dev/null 2>&1 || true; [ -n "${DOSSIER:-}" ] || rm -rf "$T"' EXIT
mkdir -p "$T"/{copies,demandes,resultats,direct}
./tests/journaux_publics.sh "$T"
[ -x "$T/hayabusa/hayabusa" ] || ./installer_hayabusa.sh "$T/hayabusa"
docker build -q -t forensicx-moteur-hayabusa .
cp "$T/journaux.zip" "$T/copies/journaux.zip"

echo "== Hayabusa lancé seul"
unzip -qo "$T/journaux.zip" -d "$T/direct"
(cd "$T/hayabusa" && ./hayabusa dfir-timeline -d "$T/direct" -w -q -N -b -O -C -t jsonl \
  -p all-field-info-verbose -o "$T/direct.jsonl" >/dev/null)

echo "== Le moteur, isolé"
ID=$(uuidgen)
printf '{"version": 1, "fichier": "journaux.zip", "sha256": "%s"}' \
  "$(sha256sum "$T/copies/journaux.zip" | cut -d' ' -f1)" >"$T/demandes/$ID.json"
docker run -d --name $NOM --user "$(id -u):$(id -g)" --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --memory 4g --cpus 2 --pids-limit 64 --tmpfs /tmp:size=64m \
  -v "$T/copies:/copies:ro" -v "$T/demandes:/demandes:ro" -v "$T/resultats:/resultats" \
  forensicx-moteur-hayabusa >/dev/null
for _ in $(seq 150); do
  grep -q '"etat": "en_cours"' "$T/resultats/$ID/etat.json" 2>/dev/null || \
    [ ! -f "$T/resultats/$ID/etat.json" ] || break
  sleep 2
done
cat "$T/resultats/$ID/etat.json" || { docker logs $NOM >&2; exit 1; }
python3 -I tests/comparer.py "$T/resultats/$ID" "$T/direct.jsonl"
[ "$(docker exec $NOM ls /sys/class/net)" = lo ]
echo "== Essai réussi"
