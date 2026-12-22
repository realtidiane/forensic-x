#!/bin/bash
# Installe tout sur une machine neuve, crée trois comptes fictifs et joue le parcours complet
# dans un navigateur. Playwright doit être disponible, ou PLAYWRIGHT_IMAGE nommer son image.
set -euo pipefail
cd "$(dirname "$0")"
[ ! -e .env ] || { echo "Déjà installé ici : l'essai ne touche pas à une installation existante." >&2; exit 1; }
docker=docker; [ -w /var/run/docker.sock ] || docker="sudo docker"

./gerer.py preparer --donnees "${1:-prive/donnees}"
$docker compose up -d --build --wait --quiet-pull

provisoires="{"
creer() { provisoires+="\"$1\":\"$(./gerer.py creer-compte "$@" | sed 's/.* //')\","; }
creer awa Awa Ndiaye awa@exemple.test responsable
creer moussa Moussa Fall moussa@exemple.test gardien
creer fatou Fatou Sarr fatou@exemple.test analyste
./gerer.py lister-comptes
export FORENSICX_ESSAI_PROVISOIRES="${provisoires%,}}"
export FORENSICX_ESSAI_MOT_DE_PASSE="essai-$(head -c 9 /dev/urandom | base64 | tr +/ -_)"
export FORENSICX_URL=https://localhost:8443

if [ -n "${PLAYWRIGHT_IMAGE:-}" ]; then
    version=${PLAYWRIGHT_IMAGE##*:v}; version=${version%%-*}
    $docker run --rm --network host --ipc host -v "$PWD/../interface/essais:/essais:ro" \
        -e FORENSICX_ESSAI_PROVISOIRES="$FORENSICX_ESSAI_PROVISOIRES" \
        -e FORENSICX_ESSAI_MOT_DE_PASSE="$FORENSICX_ESSAI_MOT_DE_PASSE" -e FORENSICX_URL="$FORENSICX_URL" \
        "$PLAYWRIGHT_IMAGE" bash -c "mkdir /tmp/e && cd /tmp/e && cp /essais/* . && npm i --silent playwright@$version && node parcours.mjs"
else
    node ../interface/essais/parcours.mjs
fi

# Ce qui ne doit pas être joignable depuis la passerelle.
for chemin in /admin/ /realms/master/ /realms/forensicx/account/ /metrics /health/ready; do
    code=$(curl -sk -o /dev/null -w '%{http_code}' "https://localhost:8443$chemin")
    [ "$code" = 404 ] || { echo "$chemin répond $code au lieu de 404" >&2; exit 1; }
done
[ "$(curl -sk -o /dev/null -w '%{http_code}' https://localhost:8443/api/affaires)" = 401 ]
if $docker compose exec -T registre python3 -c \
    "import socket; socket.create_connection(('1.1.1.1', 443), 4)" 2>/dev/null; then
    echo "Le registre peut joindre Internet." >&2; exit 1
fi
echo "Installation vérifiée."
