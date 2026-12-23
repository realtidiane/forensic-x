#!/bin/bash
# Installe l'assistant seul sur une machine neuve et lui pose trois questions avec le vrai modèle.
# MODELES : dossier qui contient déjà le modèle ; sinon il est téléchargé (5 Go).
set -euo pipefail
cd "$(dirname "$0")"
[ ! -e .env ] || { echo "Déjà installé ici : l'essai ne touche pas à une installation existante." >&2; exit 1; }
docker=docker; [ -w /var/run/docker.sock ] || docker="sudo docker"
if [ -n "$($docker volume ls -q --filter label=com.docker.compose.project=forensicx)" ]; then
    echo "Des volumes forensicx existent déjà : l'essai les effacerait. Arrêt." >&2; exit 1
fi

./gerer.py preparer --donnees donnees >/dev/null
if [ -n "${MODELES:-}" ]; then echo "FORENSICX_MODELES=$MODELES" >>.env; fi
[ -z "$($docker compose config --services | grep -x assistant)" ] ||
    { echo "L'assistant est actif sans avoir été demandé." >&2; exit 1; }
./gerer.py activer-ia
$docker compose up -d --wait assistant
$docker compose build -q noyau

$docker compose run --rm --no-deps -T noyau python3 - <<'FIN'
import json, time
import httpx2
from forensicx_noyau.question import Assistant, traduire
a = Assistant(httpx2.Client(base_url="http://assistant:11434", timeout=180), "qwen3:8b")
for question, types in (
    ("Quels fichiers ont été effacés le 12 mars 2026 ?", {"changement_fichier", "fichier_disque"}),
    ("Quels sites ont été visités entre le 1er et le 3 avril 2026 ?", {"visite_web"}),
    ("Quelles tâches planifiées lancent powershell ?", {"tache_planifiee"}),
):
    debut = time.time()
    choix = a.choisir(question)
    assert choix, "aucune réponse"
    r = traduire(question, choix)
    print(round(time.time() - debut), "s", json.dumps(r, ensure_ascii=False))
    assert r["types"] and set(r["types"]) <= types, r
a.liberer()
time.sleep(5)
assert httpx2.get("http://assistant:11434/api/ps").json()["models"] == [], "mémoire non rendue"
FIN

if $docker compose exec -T assistant bash -c 'timeout 4 bash -c "</dev/tcp/1.1.1.1/443"' 2>/dev/null; then
    echo "L'assistant peut joindre Internet." >&2; exit 1
fi
if $docker compose exec -T assistant touch /modeles/essai 2>/dev/null; then
    echo "L'assistant peut modifier son modèle." >&2; exit 1
fi
./gerer.py desactiver-ia
[ -z "$($docker compose ps -aq assistant 2>/dev/null)" ]
! grep -qE '^(COMPOSE_PROFILES|FORENSICX_MODELE)=' .env
$docker compose down -v
echo "Assistant vérifié."
