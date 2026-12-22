# Registre des preuves et coffre

Enregistre les originaux, les garde chiffrés et rend toute altération visible.
**Données de test uniquement pendant le développement.**

## Commandes

| Commande | Effet |
| --- | --- |
| `creer-cles DOSSIER` | Crée la clé du coffre et les clés de scellé, sans jamais remplacer une clé |
| `creer-base` | Crée le schéma, avec un compte administrateur de la base |
| `ouvrir-affaire`, `cloturer-affaire` | Gère une affaire |
| `deposer AFFAIRE FICHIER` | Chiffre, relit et enregistre un original, puis scelle le journal |
| `verifier PREUVE` | Relit un original et inscrit le résultat |
| `copier PREUVE`, `detruire-copie COPIE` | Gère les copies de travail |
| `sceller` | Signe la tête du journal sur le support externe |
| `controler [--complet]` | Cherche toute altération ; `--complet` relit les originaux |
| `exporter AFFAIRE` | Affiche l'historique en JSON |

`forensicx-registre COMMANDE --help` donne les options. Codes de retour : 0 sans erreur,
1 erreur, 2 anomalie trouvée par `controler`.

## API

`uvicorn --factory forensicx_registre.api:application` sert l'interface web. Elle ajoute deux
réglages : `FORENSICX_EMETTEUR`, l'adresse publique du royaume Keycloak, et
`FORENSICX_CLES_EMETTEUR`, l'adresse interne de ses clés publiques. Aucune route ne renvoie le
contenu d'une preuve.

## Configuration

| Variable | Valeur |
| --- | --- |
| `FORENSICX_BASE` | Connexion PostgreSQL ; le compte courant doit être membre de `registre_application` |
| `FORENSICX_COFFRE` | Dossier du coffre, sur le HDD chiffré |
| `FORENSICX_COPIES` | Dossier des copies de travail, sur le SSD |
| `FORENSICX_SCELLES` | Dossier des scellés, sur le second support |
| `FORENSICX_CLE_COFFRE` | Fichier `coffre.cle` |
| `FORENSICX_CLE_SCELLE` | Fichier `scelle.cle` |
| `FORENSICX_CLE_SCELLE_PUBLIQUE` | Fichier `scelle.pub` |

**Perdre `coffre.cle` rend tous les originaux illisibles.** Gardez une copie des clés hors du PC,
et jamais sur le support qui contient les scellés.

## Tests

Il faut un serveur PostgreSQL 16 ou 18 de test, où créer des bases, ainsi que `pg_dump` et `pg_restore`.

    export FORENSICX_TEST_BASE="postgresql://postgres:test@localhost:5432/postgres"
    uv sync
    uv run pytest

Sans rien installer d'autre que Docker, dans un conteneur Ubuntu 26.04 coupé du réseau :

    docker build -f Dockerfile.tests -t forensicx-registre-tests .
    docker run --rm --network none forensicx-registre-tests
