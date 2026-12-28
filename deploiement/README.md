# Installation de FORENSIC-X

Pour des données de test. Avant une affaire réelle, voyez
[Passer des essais aux vraies affaires](#passer-des-essais-aux-vraies-affaires).

## En une commande

Avec Docker seul, sous Windows, Mac ou Linux. Dans un terminal, depuis le dossier du code :

```bash
docker compose run --rm installer
```

Elle demande votre nom, construit la plateforme et donne un mot de passe provisoire. Votre compte a les trois rôles
d'enquête : responsable, gardien et analyste. Prévoyez 30 Go libres et 8 Go de mémoire pour Docker. Coupée, elle reprend
avec la même ligne.

- La même ligne suivie de `arreter` l'arrête, de `relancer` la relance, et d'`aide` donne les autres commandes.
- Les données sont dans le volume Docker `forensicx-installation`. **« Clean / Purge data » et « Reset to factory
  defaults » dans Docker Desktop effacent tout, preuves comprises.**
- `forensicx-cles.tar`, écrit dans ce dossier, contient les clés : gardez-en une copie ailleurs.
- Pour gérer les comptes depuis l'interface, créez un administrateur :
  `docker compose run --rm installer gerer creer-compte chef Awa Ndiaye chef@exemple.sn administrateur`.
- Le temps qu'elle tourne, la commande a la main sur le Docker de la machine.
- Elle ne met pas encore à jour une plateforme déjà installée.

La suite décrit l'installation à la main, sur un serveur Linux. N'utilisez pas les deux sur la même machine.

## À la main

Il faut Docker avec Compose, Python 3 et 30 Go libres, en plus de la place des preuves. Internet ne sert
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
exemple sur un disque chiffré. `prive/` contient les clés et les mots de passe des services :
gardez-en une copie hors du PC. Sans elle, aucune preuve n'est lisible.

| Rôle | Peut |
| --- | --- |
| responsable | ouvrir et clôturer une affaire, y donner accès |
| gardien | déposer et vérifier les preuves de ses affaires, contrôler le registre |
| analyste | créer et détruire les copies de travail de ses affaires, les analyser |
| auditeur | lire toutes les affaires et contrôler le registre |
| administrateur | gérer les comptes, les rôles et les sessions, surveiller le système ; aucune affaire |

## Administrateur

```bash
./gerer.py creer-compte chef-admin Awa Ndiaye awa.admin@exemple.sn administrateur
```

Ce compte ouvre l'espace d'administration : comptes, sessions, moteurs, disques, journal des comptes.
Il n'a aucun autre rôle : une personne qui enquête aussi garde un second compte pour ses affaires.

- Chaque action demande un motif et s'inscrit au journal avant d'être faite.
- Personne ne change ses propres rôles ni ne désactive son propre compte. Il reste ainsi toujours un
  administrateur actif.
- Un compte se désactive, il ne se supprime pas : son nom est dans le journal.
- Un administrateur pourrait réinitialiser un compte et entrer à la place de son titulaire, ou créer un
  auditeur. Il ne peut pas le faire sans trace : le titulaire voit un avis à sa connexion suivante, et
  les responsables et les auditeurs voient chaque nouvel auditeur pendant 30 jours.
- `gerer.py` agit directement sur Keycloak, sans passer par ce journal : gardez-le pour le premier
  administrateur et le dépannage.

Si l'espace d'administration annonce que le service des comptes refuse l'accès, par exemple après une
restauration : `./gerer.py relier-administration`.

Autres commandes : `./gerer.py lister-comptes`, `desactiver-compte`, `reinitialiser-compte`
(mot de passe ou téléphone perdu). L'administration de Keycloak n'est pas ouverte sur le réseau.

## Mon compte

Au bas du menu, sous son nom, chacun ouvre « Mon compte ». Il y change son prénom, son nom, son courriel, son
mot de passe et son téléphone, et voit ses sessions et ses dernières connexions.

- L'identifiant ne change jamais et les rôles restent à l'administrateur.
- Un changement de nom, de courriel ou de téléphone est au journal des comptes. Celui du mot de passe est au
  journal de Keycloak, et sa date est sur la fiche du compte.
- Changer de mot de passe ou de téléphone demande le mot de passe et un code, même sur un appareil de
  confiance. Un téléphone perdu demande donc une réinitialisation par l'administrateur.

Sur une plateforme déjà installée, lancez une fois, après la mise à jour : `./gerer.py regler-connexion`.

## Appareil de confiance

En tapant son code, chacun peut cocher « Faire confiance à cet appareil pendant 30 jours ». Dans ce
navigateur, seul le mot de passe est ensuite demandé.

- Jamais pour un administrateur : le code lui est demandé à chaque connexion.
- Changer de mot de passe ou de téléphone, ou réinitialiser le compte, annule la confiance partout.
- L'administrateur voit les appareils sur la fiche du compte et les retire tous d'un geste, par exemple
  après la perte d'un ordinateur. L'action est au journal.
- Chacun retire lui-même tous ses appareils : dans « Mon compte », « Oublier mes appareils ».
  Il est déconnecté partout et le retrait est au journal.

Keycloak n'a pas cette fonction : elle vient de `comptes/appareil`, un petit module compilé avec les
bibliothèques de la version installée. Si une nouvelle version de Keycloak ne lui convient plus, la
construction de l'image échoue et la plateforme en service ne change pas.

Sur une plateforme installée avant cette fonction, lancez une fois, après la mise à jour :
`./gerer.py regler-connexion`. Une sauvegarde plus ancienne, une fois restaurée, le demande aussi.

Avant de revenir à une version sans cette fonction, lancez `./gerer.py regler-connexion --retour`, puis
seulement après reprenez l'ancien code et reconstruisez. Dans l'autre ordre, Keycloak chercherait un
module absent et plus personne ne pourrait se connecter.

## Analyse de la mémoire

Volatility 3 a besoin de la table de symboles de la version exacte de Windows. Il ne la télécharge
pas : le moteur n'a pas Internet. Téléchargez une fois le lot publié par la Volatility Foundation
(environ 800 Mo) et placez-le, sans le décompresser, dans le dossier `symboles` des données :

```bash
curl -fL -o donnees/symboles/windows.zip https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip
```

Une version de Windows plus récente que ce lot demande sa propre table. L'analyse échoue alors en la
nommant, avec la commande à lancer sur le serveur. Seule cette commande utilise Internet, et elle ne
voit aucune preuve :

```bash
./gerer.py ajouter-symboles ntkrnlmp.pdb 167FE94B5641C005AC3036212A01F8DC-1
```

Au premier démarrage, le moteur prépare l'index du lot : comptez six minutes environ. Les demandes
faites pendant ce temps attendent. L'index est gardé pour les démarrages suivants.

## Analyse des journaux Windows

Rien à préparer. Déposez un journal `.evtx`, ou une archive `.zip` du dossier
`C:\Windows\System32\winevt\Logs`. Les règles de détection datent de la version d'Hayabusa installée :
elles se mettent à jour avec la plateforme.

« Dater les événements » lance Plaso, qui relève aussi les événements anodins. Prévoyez sur le disque
cinq fois la taille des journaux.

## Export d'une affaire

« Exporter l'affaire » remet une archive `.zip` : fiche, journal, empreintes, analyses et constats,
sans les preuves. L'empreinte de l'archive est inscrite au journal. Pour vérifier une copie :
`sha256sum archive.zip`, puis comparer avec l'entrée « Affaire exportée ».

## Recherche

L'écran « Recherche » d'une affaire cherche dans tous les résultats, datés ou non. Une question en
français y remplit les filtres : des règles fixes y lisent le type de résultat, le texte et les dates.
L'analyste relit et corrige ces filtres. Aucun modèle d'intelligence artificielle n'est utilisé ; mesures
dans `docs/plans/2026-12-23-ia-questions.md`.

## Mise à jour

```bash
git pull
./gerer.py mettre-a-jour                  # crée les réglages nouveaux, ne remplace rien
sudo docker compose up -d --build --wait
```

## Sauvegarde

```bash
./sauvegarde.py creer /media/cle/SAUVEGARDE          # ajoute un état, n'efface rien
./sauvegarde.py creer --complet /media/cle/SAUVEGARDE  # relit aussi les originaux déjà copiés
```

Le support doit être chiffré : les originaux le sont déjà, mais pas les noms des affaires et des
personnes. Les résultats des analyses sont copiés, pas les copies de travail. Le dossier `prive/`
non plus : gardez-le ailleurs, il est indispensable pour restaurer.

Pour restaurer sur une machine neuve, remettez votre copie de `prive/` dans `deploiement/`
(`chmod 700` sur le dossier, `chmod 600` sur les fichiers `.cle`), puis :

```bash
./gerer.py preparer
./sauvegarde.py restaurer /media/cle/SAUVEGARDE
```

La restauration refuse des clés qui ne sont pas celles de la sauvegarde, et un registre qui contient déjà quelque chose. Elle finit par
relire tous les originaux. Si un scellé plus récent que l'état restauré existe, le contrôle le
signale : c'est voulu, des entrées manquent.

## Changer de serveur

Pour passer de la machine virtuelle à un serveur Linux physique. Prévoyez un support chiffré au moins
aussi grand que le coffre et les résultats, et une plage sans utilisateurs.

1. Sur l'ancien serveur : `./sauvegarde.py creer --migration /media/cle/MIGRATION`. La commande
   relit tous les originaux, refuse de continuer si une analyse tourne ou si le contrôle trouve une
   anomalie, arrête la plateforme, copie tout et relève l'empreinte de chaque table et de chaque
   résultat. L'ancien serveur reste arrêté : rien ne peut s'y ajouter après la copie.
2. Copiez à part le dossier `prive/`, par un autre support : avec les deux, on lit les preuves.
3. Sur le nouveau : installez Docker, le même code (`git log -1` doit être identique) et remettez
   `prive/` comme pour une restauration. Puis `./gerer.py preparer --donnees DOSSIER`.
4. `./sauvegarde.py restaurer /media/cle/MIGRATION`. La commande compare chaque table et chaque
   résultat à l'ancien serveur, puis relit tous les originaux. Elle doit afficher « Rien n'a été
   perdu ». Au moindre écart, elle s'arrête et le nomme.
5. Connectez-vous, ouvrez une affaire, lancez une analyse. N'effacez l'ancien serveur qu'ensuite.

Ne suivent pas : les copies de travail, à recréer depuis chaque preuve, et les tables de symboles
ajoutées à la main, à remettre avec `./gerer.py ajouter-symboles` ou en copiant le dossier `symboles`.

## Passer des essais aux vraies affaires

Le journal des preuves ne s'efface pas : une affaire d'essai y reste. La même machine peut servir,
mais la plateforme doit repartir vide, avec des clés neuves.

1. **Finir les essais.** Gardez une sauvegarde si vous y tenez.
2. **Chiffrer la machine** dans VMware Workstation. Copiez d'abord son dossier sur un autre support,
   éteignez-la, supprimez ses instantanés (« snapshots ») : le chiffrement est refusé tant qu'il en
   reste. Puis VM > Settings > Options > Access Control > Encrypt, avec le type « Full », le seul qui
   couvre les disques. Comptez de quelques minutes à plusieurs heures. Un mot de passe perdu ne se
   retrouve pas. Quand la machine chiffrée a redémarré et que tout va bien, effacez la copie : elle
   n'est pas chiffrée.
3. **Repartir de zéro.** Les commandes suivantes effacent sans retour toutes les affaires, tous les
   originaux, les comptes et les clés de cette installation. Remplacez `DOSSIER` par celui qu'indique
   `FORENSICX_COFFRE` dans `.env`.

   ```bash
   sudo docker compose down -v
   rm -rf DOSSIER/{coffre,copies,scelles,analyses,symboles} .env prive
   ./gerer.py preparer --donnees DOSSIER --scelles SUPPORT_EXTERNE
   sudo docker compose up -d --build --wait
   ```

4. **Retirer les accès des essais** : `sudo` sans mot de passe, connexion de Claude, clés de
   `~/.ssh/authorized_keys` dont vous ne connaissez pas l'usage.
5. **Copier `prive/`** hors du PC et faire une première sauvegarde.

La relecture extérieure du registre et du coffre reste nécessaire avant tout usage en justice.

## Réseaux

| Réseau | Services | Internet |
| --- | --- | --- |
| `preuves` | registre et sa base | non |
| `analyses` | noyau et sa base | non |
| aucun | moteurs d'analyse : ils échangent par dossiers | non |
| `identites` | Keycloak et sa base | non |
| `facade` | passerelle, registre, noyau, administration, Keycloak | non |
| `exterieur` | passerelle seule, ouverte sur 127.0.0.1 par défaut | oui |

## Essai complet

`./essai.sh` installe tout sur une machine où rien n'est encore préparé, crée trois comptes
fictifs et joue un dossier entier dans un navigateur. La CI le lance avant chaque fusion.
Sur une machine où la plateforme est installée, passez par `../outils/verification/verifier.sh
installation`, qui travaille dans un conteneur à part.
