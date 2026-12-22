#!/usr/bin/env bash
# Compare le conteneur, sans réseau, à Plaso lancé seul sur des journaux publics.
# Il faut : docker, python3, curl, 2 Go libres. DOSSIER garde les téléchargements.
set -euo pipefail
cd "$(dirname "$0")/.."
T=${DOSSIER:-$(mktemp -d)}
NOM=forensicx-essai-plaso-$$
trap 'docker rm -f $NOM >/dev/null 2>&1 || true; [ -n "${DOSSIER:-}" ] || rm -rf "$T"' EXIT
mkdir -p "$T"/{copies,demandes,resultats,direct}
../hayabusa/tests/journaux_publics.sh "$T"
docker build -q -t forensicx-moteur-plaso .
cp "$T/journaux.zip" "$T/copies/journaux.zip"

echo "== Plaso lancé seul"
docker run --rm --user "$(id -u):$(id -g)" --network none -v "$T/copies:/copies:ro" \
  -v "$T/direct:/direct" -w /direct forensicx-moteur-plaso sh -ec '
    log2timeline --unattended --status_view none --logfile l.log.gz --parsers winevtx \
      --storage-file c.plaso /copies/journaux.zip
    psort --unattended --status_view none --logfile p.log.gz -o dynamic \
      --fields datetime,timestamp_desc,record_number,display_name -w direct.csv c.plaso' >/dev/null

echo "== Le moteur, isolé"
ID=$(uuidgen)
printf '{"version": 1, "fichier": "journaux.zip", "sha256": "%s"}' \
  "$(sha256sum "$T/copies/journaux.zip" | cut -d' ' -f1)" >"$T/demandes/$ID.json"
docker run -d --name $NOM --user "$(id -u):$(id -g)" --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --memory 4g --cpus 2 --pids-limit 64 --tmpfs /tmp:size=64m \
  -v "$T/copies:/copies:ro" -v "$T/demandes:/demandes:ro" -v "$T/resultats:/resultats" \
  forensicx-moteur-plaso >/dev/null
for _ in $(seq 300); do
  grep -q '"etat": "en_cours"' "$T/resultats/$ID/etat.json" 2>/dev/null || \
    [ ! -f "$T/resultats/$ID/etat.json" ] || break
  sleep 2
done
cat "$T/resultats/$ID/etat.json" || { docker logs $NOM >&2; exit 1; }
if ! python3 -I tests/comparer.py "$T/resultats/$ID" "$T/direct/direct.csv"; then
  tail -n 5 "$T/resultats/$ID"/bruts/*.erreurs.txt >&2; docker logs $NOM >&2; exit 1
fi
[ "$(docker exec $NOM ls /sys/class/net)" = lo ]
echo "== Essai réussi"
