#!/usr/bin/env bash
# Lancé par verifier.sh dans le conteneur jetable. Le code arrive par l'entrée standard.
set -euo pipefail
moteurs="volatility hayabusa plaso zeek sleuthkit suricata web programme"

if [ "$(id -u)" = 0 ]; then
    # Sans cela, Docker ne peut pas limiter la mémoire de ses propres conteneurs.
    mkdir -p /sys/fs/cgroup/init
    xargs -rn1 </sys/fs/cgroup/cgroup.procs >/sys/fs/cgroup/init/cgroup.procs 2>/dev/null || true
    sed 's/ / +/g; s/^/+/' /sys/fs/cgroup/cgroup.controllers >/sys/fs/cgroup/cgroup.subtree_control
    rm -f /var/run/docker.pid
    dockerd >/var/log/dockerd.log 2>&1 </dev/null &
    for _ in $(seq 60); do docker info >/dev/null 2>&1 && break; sleep 1; done
    docker info >/dev/null || { tail /var/log/dockerd.log >&2; exit 1; }
    # Docker vient de relancer les restes d'un essai précédent, qui ont recréé des dossiers dans
    # /code au nom de root : les retirer avant d'y déposer le code.
    docker ps -aq --filter label=com.docker.compose.project=forensicx | xargs -r docker rm -f >/dev/null
    docker volume ls -q --filter label=com.docker.compose.project=forensicx | xargs -r docker volume rm >/dev/null
    rm -rf /code && mkdir /code && tar x -C /code
    chown -R ubuntu: /code /donnees
    exec setpriv --reuid ubuntu --regid ubuntu --init-groups env HOME=/home/ubuntu "$0" "$@" </dev/null
fi

export UV_CACHE_DIR=/donnees/uv UV_LINK_MODE=copy npm_config_cache=/donnees/npm

python() { (cd "$1" && uv sync -q --locked && uv run -q ruff check . && uv run -q ruff format --check . && uv run -q pytest -q); }

registre() {
    cd /code/registre
    docker build -q -f Dockerfile.tests -t forensicx-registre-tests . >/dev/null
    docker run --rm --network none forensicx-registre-tests
    uv sync -q --locked && uv run -q ruff check . ../deploiement && uv run -q ruff format --check . ../deploiement
}

noyau() {
    docker rm -f base-essai >/dev/null 2>&1 || true
    docker run -d --name base-essai -e POSTGRES_PASSWORD=test -p 127.0.0.1:5432:5432 postgres:18 >/dev/null
    until docker exec base-essai pg_isready -qh 127.0.0.1 -U postgres; do sleep 1; done
    export FORENSICX_TEST_BASE=postgresql://postgres:test@localhost:5432/postgres
    python /code/noyau
    docker rm -f base-essai >/dev/null
}

administration() { python /code/administration; }

moteur() {
    for m in $moteurs; do
        cmp /code/moteurs/volatility/src/moteur_volatility/echange.py "/code/moteurs/$m/src/moteur_$m/echange.py"
    done
    cmp /code/moteurs/suricata/src/moteur_suricata/captures.py /code/moteurs/zeek/src/moteur_zeek/captures.py
    python "/code/moteurs/$1"
    cd "/code/moteurs/$1" && ./tests/essai.sh
}

# Avec le vrai modèle, gardé dans /donnees : à demander par son nom, car il occupe 7 Go de mémoire.
assistant() {
    mkdir -p /donnees/modeles
    MODELES=/donnees/modeles /code/deploiement/essai-assistant.sh
}

installation() {
    cd /code
    export IMAGE_PUBLIQUE=/donnees/image-publique HORS_LIGNE=oui FORENSICX_ESSAI_IMAGES=/donnees/captures
    mkdir -p "$IMAGE_PUBLIQUE" "$FORENSICX_ESSAI_IMAGES"
    moteurs/volatility/tests/image_publique.sh "$IMAGE_PUBLIQUE"
    moteurs/hayabusa/tests/journaux_publics.sh "$IMAGE_PUBLIQUE"
    moteurs/zeek/tests/captures_publiques.sh "$IMAGE_PUBLIQUE"
    moteurs/sleuthkit/tests/images_publiques.sh "$IMAGE_PUBLIQUE"
    rm -f "$IMAGE_PUBLIQUE/poste-windows.dd"
    moteurs/sleuthkit/tests/disque_windows.sh "$IMAGE_PUBLIQUE"
    (cd interface && npm ci --no-audit --no-fund && npm run build && npm install --no-save --no-audit --no-fund playwright@1.66.1)
    deploiement/essai.sh || { cd deploiement && docker compose logs --tail 80; return 1; }
}

[ $# -gt 0 ] || set -- registre noyau administration $moteurs installation
declare -A resultats
echecs=0
for v in "$@"; do
    debut=$SECONDS
    echo "=== $v"
    case " $moteurs " in *" $v "*) commande="moteur $v" ;; *) commande=$v ;; esac
    # Un sous-processus par vérification : « set -e » n'agit pas dans une fonction testée par « if ».
    set +e; (set -e; $commande); code=$?; set -e
    [ $code = 0 ] && resultats[$v]="réussi" || { resultats[$v]="ÉCHEC"; echecs=$((echecs + 1)); }
    resultats[$v]+=" en $((SECONDS - debut)) s"
done
echo "=== Résultat"
for v in "$@"; do echo "$v : ${resultats[$v]}"; done
[ $echecs = 0 ]
