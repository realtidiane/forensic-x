# FORENSIC-X

Plateforme d'investigation numérique à usage interne. Code propriétaire.

**Ce dépôt ne contient jamais de preuve, de clé, de mot de passe ni d'export d'affaire.**

| Dossier | Contenu | État |
| --- | --- | --- |
| `registre/` | Registre des preuves, coffre chiffré, journal chaîné, scellés, API | Phase 1, lots 1 et 2 |
| `noyau/` | [Analyses, constats, liens et rapport](noyau/README.md) | Phases 2, 4 et 5 |
| `administration/` | [Comptes, sessions et état du système](administration/README.md) | Après la phase 6 |
| `interface/` | Interface web | Phase 1, lot 2 |
| `deploiement/` | [Installation](deploiement/README.md), comptes et rôles, essai complet | Phase 1, lot 2 |
| `moteurs/volatility/` | [Moteur mémoire](moteurs/volatility/README.md), indépendant du reste | Phase 2, lot 1 |
| `moteurs/hayabusa/` | [Moteur des journaux Windows](moteurs/hayabusa/README.md), indépendant du reste | Phase 2, lot 3 |
| `moteurs/plaso/` | [Moteur de chronologie](moteurs/plaso/README.md) | Phase 2, lot 4 |
| `moteurs/zeek/` | [Moteur réseau](moteurs/zeek/README.md) | Phase 3, lot 1 |
| `moteurs/suricata/` | [Moteur des alertes réseau](moteurs/suricata/README.md) | Phase 3, lot 2 |
| `moteurs/programme/` | [Moteur des programmes suspects](moteurs/programme/README.md) | Phase 6 |
| `moteurs/web/` | [Moteur des journaux de serveurs web](moteurs/web/README.md) | Après la phase 5 |
| `moteurs/sleuthkit/` | [Moteur disque](moteurs/sleuthkit/README.md) | Phase 3, lot 3 |
| `outils/` | Contrôle du dépôt avant envoi, vérifications sans GitHub, banc de mesure des IA locales | Phase 1, lot 1 |
| `docs/plans/` | Plans de développement | |

## Avant le premier envoi

    git config core.hooksPath .githooks

Ce réglage lance `outils/controle_depot.py`, qui refuse les fichiers interdits.

## Vérifier

    outils/verification/verifier.sh               # tout, sans GitHub : plus d'une heure
    outils/verification/verifier.sh changes       # ce que la branche peut casser, et l'installation complète
    outils/verification/verifier.sh plaso noyau   # une partie

Sur GitHub, les essais courts suivent chaque envoi. Les longs attendent l'étiquette `avant-fusion`.
