#!/usr/bin/env bash
# Recopie moteurs/volatility, avec son historique, dans le dépôt forensic-x-volatility.
# À lancer depuis main à jour. Aucune copie forcée : un dépôt qui a divergé arrête le script.
set -euo pipefail
cd "$(dirname "$0")/.."
depot=${1:-https://github.com/realtidiane/forensic-x-volatility}
git push "$depot" "$(git subtree split -q --prefix moteurs/volatility):refs/heads/main"
