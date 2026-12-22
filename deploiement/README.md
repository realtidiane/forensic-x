# Installation de FORENSIC-X

Pour des données de test. Avant une affaire réelle : machine chiffrée et neuve, scellés sur un
support externe, relecture extérieure du registre et du coffre.

Il faut Docker avec Compose, Python 3 et environ 6 Go libres pour les images. Internet ne sert
qu'à construire les images.

```bash
cd deploiement
./gerer.py preparer                       # clés, mots de passe, dossiers : une seule fois
sudo docker compose up -d --build --wait
./gerer.py creer-compte awa Awa Ndiaye awa@exemple.sn responsable
```

Ouvrez <https://localhost:8443> sur cette machine. Le navigateur signale un certificat inconnu :
il est créé par la passerelle. À la première connexion, chacun choisit son mot de passe et
enregistre un code à usage unique dans une application d'authentification du téléphone.

`preparer --donnees DOSSIER --scelles DOSSIER` place le coffre et les scellés ailleurs, par
exemple sur un disque chiffré. `prive/` contient les clés : gardez-en une copie hors du PC. Sans
`coffre.cle`, aucune preuve n'est lisible.

| Rôle | Peut |
| --- | --- |
| responsable | ouvrir et clôturer une affaire, y donner accès |
| gardien | déposer et vérifier les preuves de ses affaires, contrôler le registre |
| analyste | créer et détruire les copies de travail de ses affaires |
| auditeur | lire toutes les affaires et contrôler le registre |

Autres commandes : `./gerer.py lister-comptes`, `desactiver-compte`, `reinitialiser-compte`
(mot de passe ou téléphone perdu). L'administration de Keycloak n'est pas ouverte sur le réseau.

## Réseaux

| Réseau | Services | Internet |
| --- | --- | --- |
| `preuves` | registre et sa base | non |
| `identites` | Keycloak et sa base | non |
| `facade` | passerelle, registre, Keycloak | non |
| `exterieur` | passerelle seule, ouverte sur 127.0.0.1 par défaut | oui |

## Essai complet

`./essai.sh` installe tout sur une machine où rien n'est encore préparé, crée trois comptes
fictifs et joue un dossier entier dans un navigateur. La CI le lance à chaque pull request.
