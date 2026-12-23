#!/usr/bin/env bash
# Joue toutes les vérifications du dépôt sans GitHub, sur le dernier commit :
#   outils/verification/verifier.sh [registre|noyau|administration|assistant|MOTEUR|installation]...
# Sans argument : toutes, sauf « assistant », qui demande le modèle et 7 Go de mémoire.
# « changes [BASE] » ne joue que ce que les commits depuis BASE (origin/main par défaut) peuvent
# casser, installation complète toujours comprise. Tout se passe dans un conteneur qui a son propre
# Docker : une plateforme installée sur la même machine n'est ni arrêtée ni modifiée. Il faut Docker
# et 30 Go libres.
# Deux volumes gardent les images et les téléchargements d'une fois à l'autre :
#   docker volume rm forensicx-verification-docker forensicx-verification-donnees
set -euo pipefail
cd "$(dirname "$0")/../.."
docker=docker; [ -w /var/run/docker.sock ] || docker="sudo docker"
nom=forensicx-verification

if [ "${1:-}" = changes ]; then
    changes=$(git diff --name-only "${2:-origin/main}...HEAD")
    set --
    if grep -qE '^outils/verification/(Dockerfile|dans_la_machine)' <<<"$changes"; then
        echo "La machine de vérification a changé : tout est rejoué."
    else
        grep -qE '^(registre|deploiement)/' <<<"$changes" && set -- "$@" registre
        grep -q '^noyau/' <<<"$changes" && set -- "$@" noyau
        grep -q '^administration/' <<<"$changes" && set -- "$@" administration
        for m in moteurs/*/; do
            m=$(basename "$m"); grep -q "^moteurs/$m/" <<<"$changes" && set -- "$@" "$m"
        done
        set -- "$@" installation
    fi
fi

python3 outils/controle_depot.py HEAD
git diff --quiet HEAD || echo "Attention : les changements non enregistrés ne sont pas vérifiés." >&2
$docker build -q -t $nom outils/verification >/dev/null
# --privileged : Docker dans Docker en a besoin. Ne vérifiez ainsi que votre propre code.
git archive HEAD | $docker run --rm -i --privileged --cgroupns private --name $nom \
    --memory "${MEMOIRE:-9g}" --cpus "${CPUS:-5}" \
    -v $nom-docker:/var/lib/docker -v $nom-donnees:/donnees $nom "$@"
