# FORENSIC-X

Plateforme d'investigation numérique à usage interne. Code propriétaire.

**Ce dépôt ne contient jamais de preuve, de clé, de mot de passe ni d'export d'affaire.**

| Dossier | Contenu | État |
| --- | --- | --- |
| `registre/` | Registre des preuves, coffre chiffré, journal chaîné, scellés | Phase 1, lot 1 |
| `outils/` | Contrôle du dépôt avant envoi | Phase 1, lot 1 |
| `docs/plans/` | Plans de développement | |

## Avant le premier envoi

    git config core.hooksPath .githooks

Ce réglage lance `outils/controle_depot.py`, qui refuse les fichiers interdits.
