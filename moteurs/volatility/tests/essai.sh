#!/usr/bin/env bash
# Compare le conteneur, sans réseau, à Volatility 3 lancé seul sur une image publique.
# Il faut : docker, uv, curl, unzip, 5 Go libres. DOSSIER garde les téléchargements s'il est donné.
set -euo pipefail
cd "$(dirname "$0")/.."
T=${DOSSIER:-$(mktemp -d)}
NOM=forensicx-essai-moteur-$$
trap 'docker rm -f $NOM >/dev/null 2>&1 || true; [ -n "${DOSSIER:-}" ] || rm -rf "$T"' EXIT
mkdir -p "$T"/{copies,demandes,resultats,direct,cache,index}

echo "== Téléchargement"
./tests/image_publique.sh "$T"
docker build -q -t forensicx-moteur-volatility .
ln -f "$T/memoire.dmp" "$T/copies/memoire.dmp"
head -c 5000000 /dev/urandom >"$T/copies/bruit.raw"

echo "== Volatility 3 lancé seul"
uv sync -q --locked
for commande in windows.pslist windows.psscan windows.cmdline windows.netscan; do
  uv run -q vol --offline -q -s "$T/symboles" --cache-path "$T/cache" -r json \
    -f "$T/copies/memoire.dmp" $commande >"$T/direct/$commande.json"
done

echo "== Le moteur, isolé"
demander() { # identifiant, fichier
  printf '{"version": 1, "fichier": "%s", "sha256": "%s"}' "$2" \
    "$(sha256sum "$T/copies/$2" | cut -d' ' -f1)" >"$T/demandes/$1.json"
}
attendre() { # identifiant, état voulu
  for _ in $(seq 150); do
    if grep -q "\"etat\": \"$2\"" "$T/resultats/$1/etat.json" 2>/dev/null; then return; fi
    sleep 2
  done
  echo "État $2 jamais atteint" >&2
  cat "$T/resultats/$1/etat.json" >&2 || true
  docker logs $NOM >&2
  return 1
}
MEMOIRE=$(uuidgen) BRUIT=$(uuidgen)
demander "$MEMOIRE" memoire.dmp
demander "$BRUIT" bruit.raw
docker run -d --name $NOM --user "$(id -u):$(id -g)" --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --memory 4g --cpus 2 --pids-limit 64 --tmpfs /tmp:size=512m \
  -v "$T/copies:/copies:ro" -v "$T/demandes:/demandes:ro" -v "$T/symboles:/symboles:ro" \
  -v "$T/index:/index" -v "$T/resultats:/resultats" forensicx-moteur-volatility >/dev/null
attendre "$MEMOIRE" terminee
attendre "$BRUIT" echouee
cat "$T/resultats/$BRUIT/etat.json"
python3 -I tests/comparer.py "$T/resultats/$MEMOIRE" "$T/direct"

echo "== Isolement"
docker exec $NOM python3 -c '
import os, socket
assert os.getuid() != 0
assert [n for _, n in socket.if_nameindex()] == ["lo"], "réseau présent"
for dossier in ("/copies", "/demandes", "/symboles", "/opt", "/"):
    try:
        open(f"{dossier}/essai", "w")
    except OSError:
        continue
    raise SystemExit(f"écriture possible dans {dossier}")
print("Aucun réseau, écriture limitée aux résultats.")'
echo "== Essai réussi"
