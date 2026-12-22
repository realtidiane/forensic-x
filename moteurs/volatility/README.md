# Moteur mémoire : Volatility 3

Lance Volatility 3 sans le modifier et convertit ses sorties JSON au
[format commun](https://github.com/realtidiane/forensic-x/blob/main/docs/format-analyses.md).

**Ce dossier est indépendant du reste.** Il n'importe aucun code de FORENSIC-X, et le reste
n'importe rien d'ici. La licence de Volatility 3 (VSL 1.0) peut obliger à publier ce dossier s'il
est un jour fourni à des tiers. Il se modifie dans FORENSIC-X, `moteurs/volatility`, puis
`outils/publier-volatility.sh` le recopie avec son historique dans le dépôt `forensic-x-volatility`.

    docker build -t forensicx-moteur-volatility .

| Dossier du conteneur | Accès | Contenu |
| --- | --- | --- |
| `/copies` | lecture | Copies de travail |
| `/demandes` | lecture | Demandes |
| `/symboles` | lecture | Tables de symboles, dont `windows/` |
| `/index` | écriture | Index des tables de symboles, à garder d'un démarrage à l'autre |
| `/resultats` | écriture | Résultats |

Essai avec l'image publique du projet Volatility (700 Mo à télécharger) : `tests/essai.sh`.
