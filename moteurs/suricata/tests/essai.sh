#!/usr/bin/env bash
# Compare le conteneur, sans réseau, à Suricata lancé seul sur des captures publiques.
# Il faut : docker, python3, curl. DOSSIER garde les téléchargements.
set -euo pipefail
cd "$(dirname "$0")/.."
T=${DOSSIER:-$(mktemp -d)}
NOM=forensicx-essai-suricata-$$
trap 'docker rm -f $NOM >/dev/null 2>&1 || true; [ -n "${DOSSIER:-}" ] || rm -rf "$T"' EXIT
mkdir -p "$T"/{copies,demandes,resultats,direct}
./tests/captures_publiques.sh "$T/copies"
docker build -q -t forensicx-moteur-suricata .

demarrer() {
  docker run --user "$(id -u):$(id -g)" --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --memory 4g --cpus 2 --pids-limit 64 --tmpfs /tmp:size=64m "$@"
}
demarrer -d --name $NOM -v "$T/copies:/copies:ro" -v "$T/demandes:/demandes:ro" \
  -v "$T/resultats:/resultats" forensicx-moteur-suricata >/dev/null

for capture in "$T"/copies/*; do
  nom=$(basename "$capture")
  echo "== $nom"
  mkdir -p "$T/direct/$nom"
  demarrer --rm -v "$T/copies:/copies:ro" -v "$T/direct/$nom:/sortie" -w /sortie \
    forensicx-moteur-suricata suricata -c /opt/suricata.yaml -S /opt/regles/toutes.rules \
    -r "/copies/$nom" -l /sortie -k none --runmode single \
    --set vars.address-groups.EXTERNAL_NET=any --set stream.midstream=true >/dev/null 2>&1
  id=$(cat /proc/sys/kernel/random/uuid)
  printf '{"version": 1, "fichier": "%s", "sha256": "%s"}' "$nom" \
    "$(sha256sum "$capture" | cut -d' ' -f1)" >"$T/demandes/$id.partiel"
  mv "$T/demandes/$id.partiel" "$T/demandes/$id.json"
  etat=$T/resultats/$id/etat.json
  for _ in $(seq 300); do
    [ ! -f "$etat" ] || grep -q '"etat": "en_cours"' "$etat" || break
    sleep 1
  done
  grep -q '"etat": "terminee"' "$etat" || { cat "$etat"; docker logs $NOM >&2; exit 1; }
  cat "$etat"
  # L'injection SQL doit être vue : sans alerte nulle part, la comparaison ne prouverait rien.
  minimum=0; [[ $nom != cooper-grill* ]] || minimum=1
  python3 -I tests/comparer.py "$T/resultats/$id" "$T/direct/$nom/alertes.jsonl" "$minimum"
done
[ "$(docker exec $NOM ls /sys/class/net)" = lo ]
echo "== Essai réussi"
