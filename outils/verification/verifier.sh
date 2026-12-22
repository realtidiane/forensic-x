#!/usr/bin/env bash
# Joue toutes les vérifications du dépôt sans GitHub, sur le dernier commit :
#   outils/verification/verifier.sh [registre|noyau|MOTEUR|installation]...
# Sans argument : toutes. Tout se passe dans un conteneur qui a son propre Docker : une plateforme
# installée sur la même machine n'est ni arrêtée ni modifiée. Il faut Docker et 30 Go libres.
# Deux volumes gardent les images et les téléchargements d'une fois à l'autre :
#   docker volume rm forensicx-verification-docker forensicx-verification-donnees
set -euo pipefail
cd "$(dirname "$0")/../.."
docker=docker; [ -w /var/run/docker.sock ] || docker="sudo docker"
nom=forensicx-verification

python3 outils/controle_depot.py HEAD
git diff --quiet HEAD || echo "Attention : les changements non enregistrés ne sont pas vérifiés." >&2
$docker build -q -t $nom outils/verification >/dev/null
# --privileged : Docker dans Docker en a besoin. Ne vérifiez ainsi que votre propre code.
git archive HEAD | $docker run --rm -i --privileged --cgroupns private --name $nom \
    --memory "${MEMOIRE:-9g}" --cpus "${CPUS:-5}" \
    -v $nom-docker:/var/lib/docker -v $nom-donnees:/donnees $nom "$@"
