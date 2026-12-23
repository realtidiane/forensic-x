#!/usr/bin/env bash
# Compare le conteneur, sans réseau, à un calcul séparé sur un journal public.
# Il faut : docker, python3, curl. DOSSIER garde les téléchargements.
set -euo pipefail
cd "$(dirname "$0")/.."
T=${DOSSIER:-$(mktemp -d)}
NOM=forensicx-essai-web-$$
trap 'docker rm -f $NOM >/dev/null 2>&1 || true; [ -n "${DOSSIER:-}" ] || rm -rf "$T"' EXIT
mkdir -p "$T"/{copies,demandes,resultats}
# Journal d'exemple publié par Elastic (licence Apache 2.0).
empreinte=f15c31e905f86c7b4b6ab44aee74d0a2086dce89f010187d983edea7ef0364ef
[ -f "$T/copies/access.log" ] || curl -fsSL --retry 3 -o "$T/copies/access.log" \
  "https://raw.githubusercontent.com/elastic/examples/6d86454ebb7a850bcd7e80abe86fe683370018a6/Common%20Data%20Formats/apache_logs/apache_logs"
echo "$empreinte  $T/copies/access.log" | sha256sum -c --quiet
docker build -q -t forensicx-moteur-web .

docker run -d --name $NOM --user "$(id -u):$(id -g)" --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --memory 4g --cpus 2 --pids-limit 64 --tmpfs /tmp:size=64m \
  -v "$T/copies:/copies:ro" -v "$T/demandes:/demandes:ro" -v "$T/resultats:/resultats" \
  forensicx-moteur-web >/dev/null
id=$(cat /proc/sys/kernel/random/uuid)
printf '{"version": 1, "fichier": "access.log", "sha256": "%s"}' "$empreinte" >"$T/demandes/$id.partiel"
mv "$T/demandes/$id.partiel" "$T/demandes/$id.json"
etat=$T/resultats/$id/etat.json
for _ in $(seq 60); do
  [ ! -f "$etat" ] || grep -q '"etat": "en_cours"' "$etat" || break
  sleep 1
done
grep -q '"etat": "terminee"' "$etat" || { cat "$etat"; docker logs $NOM >&2; exit 1; }
cat "$etat"
python3 -I tests/comparer.py "$T/resultats/$id" "$T/copies/access.log"
[ "$(docker exec $NOM ls /sys/class/net)" = lo ]
echo "== Essai réussi"
