<p align="center">
  <img src="interface/public/icone.svg" width="72" alt="">
</p>

<h1 align="center">FORENSIC-X</h1>

<p align="center">
  Plateforme d'investigation numérique, de la réception d'une preuve au rapport.<br>
  Elle fonctionne sur votre machine, sans envoyer de preuve à l'extérieur.
</p>

<p align="center">
  <a href="#ce-quelle-fait">Fonctions</a> ·
  <a href="#visite-guidée">Visite guidée</a> ·
  <a href="#installation">Installation</a> ·
  <a href="docs/essayer.md">L'essayer</a> ·
  <a href="#premiers-pas">Premiers pas</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#limites-connues">Limites</a> ·
  <a href="#développement">Développement</a>
</p>

![Ce que trois supports saisis ont en commun : les mêmes documents, sous de faux noms](docs/captures/liens.webp)

FORENSIC-X réunit des outils d'analyse reconnus (Volatility 3, Hayabusa, Plaso, Zeek, Suricata, The
Sleuth Kit, capa, YARA-X et FLOSS) derrière une seule interface en français. Autour d'eux, quatre
composants écrits pour elle :

- un **registre des preuves**, qui chiffre les originaux et inscrit chaque geste dans un journal où une
  modification se voit ;
- un **lecteur de courriels et de documents**, qui ouvre les boîtes Outlook, les fichiers bureautiques et les
  exports de téléphone, retrouve des courriels effacés et signale les faux noms ;
- un **moteur de liens**, qui rapproche des preuves différentes et explique pourquoi ;
- un **rapport**, où chaque phrase cite les constats qui la prouvent.

> [!IMPORTANT]
> **Usage interne, code propriétaire.** La plateforme a été essayée sur des données de test et des cas
> publics, pas sur une affaire réelle. Le registre et le coffre n'ont pas encore eu de relecture
> extérieure : il en faut une avant tout usage en justice.

<!-- Vidéo guide : ajouter son lien ici quand elle est en ligne. -->

> [!TIP]
> **Vous découvrez FORENSIC-X ?** Suivez [Essayer et donner son avis](docs/essayer.md) : installation, petite enquête
> d'entraînement avec des journaux publics, puis six questions.

> [!CAUTION]
> Ce dépôt ne contient jamais de preuve, de clé, de mot de passe ni d'export d'affaire.

## Ce qu'elle fait

| Vous déposez | Outil | Vous obtenez |
| --- | --- | --- |
| Une capture de mémoire Windows | [Volatility 3](moteurs/volatility/README.md) | Processus, connexions, code injecté |
| Une image de disque, de clé, de CD ou de machine virtuelle (brute, E01, ISO, VMDK, VHD, VHDX, VDI, QCOW2, entière ou coupée) | [The Sleuth Kit](moteurs/sleuthkit/README.md) | Fichiers, effacés compris, anciennes versions gardées par Windows, registre, tâches planifiées, historique web, extraction d'un fichier |
| Une boîte Outlook (`.pst`, `.ost`, `.msg`), MBOX ou EML, des documents, une archive, un export de téléphone ou de compte Google, ou ce que le moteur disque a sorti d'une image | [Moteur des documents](moteurs/documents/README.md), écrit pour la plateforme | Courriels et pièces jointes, effacés compris, textes, auteurs, photos, messages, appels, contacts, fichiers ouverts, faux noms |
| Des journaux Windows (`.evtx`) | [Hayabusa](moteurs/hayabusa/README.md) | Alertes classées par gravité |
| Des journaux Windows (`.evtx`) | [Plaso](moteurs/plaso/README.md) | Chaque événement daté, pour la chronologie |
| Une capture réseau (`.pcap`, `.pcapng`) | [Zeek](moteurs/zeek/README.md) | Connexions, noms demandés, échanges web, certificats |
| Une capture réseau (`.pcap`, `.pcapng`) | [Suricata](moteurs/suricata/README.md) | Alertes sur des attaques connues |
| Des journaux Apache, nginx ou IIS | [Moteur web](moteurs/web/README.md), écrit pour la plateforme | Visiteurs, requêtes, indices d'attaque |
| Un programme, un script ou un document suspect | [capa, YARA-X, FLOSS](moteurs/programme/README.md) | Capacités, règles reconnues, textes cachés, sans jamais le lancer |

La page de chaque moteur dit aussi ce qu'il ne voit pas.

**Pas d'intelligence artificielle dans cette version.** Plusieurs modèles ont été mesurés et écartés :
trop lents ou trop souvent faux. La recherche en français, les pistes à vérifier et le texte
proposé pour le rapport suivent des règles fixes, que l'analyste relit.

## Visite guidée

Ces captures suivent un cas public, la [fuite de documents publiée par le NIST](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html)
pour s'entraîner : le PC d'un employé, une clé USB et un CD. Tout y est inventé, personnages et documents compris. Les
résultats affichés sont ceux de la plateforme, sans retouche ; les liens confirmés et les phrases du rapport ont été saisis
pour l'exemple.

| Déposé | Relevé par la plateforme |
| --- | --- |
| Le disque du PC (7,8 Go), la clé et le CD | 105 608 fichiers et dossiers sur le PC, dont 7 688 effacés |
| Les courriels et documents sortis des trois supports | 36 courriels, doublons compris, 13 traces de stockage en ligne, 17 documents aux faux noms sur chaque support |
| Le tout, rapproché | 22 liens entre les supports |

Une affaire se mène en trois étapes, toujours visibles en haut : **Preuves**, **Investigation**,
**Rapport**. À côté, la plateforme dit la prochaine action. Les écrans plus techniques restent dans
« Vues détaillées ».

### 1. Preuves : déposer, copier, analyser

L'original est scellé et ne change plus. Une seule demande crée la copie, la vérifie et lance les
analyses conseillées ; chaque acte est inscrit au journal. Le dessin est l'empreinte SHA-256 du fichier.

![Le disque du PC : dépôt, copie vérifiée, analyses, et son scellé](docs/captures/preuves.webp)

### 2. Investigation : établir ce qui s'est passé, et quand

Un cadre tracé sur la frise ne garde qu'une période, ici quatre jours de mars 2015. Les alertes les plus courantes ont
une explication simple ; les autres gardent leur nom technique, et l'écran le dit.

![Quatre jours de l'affaire : deux types d'alertes graves, expliqués, et les pistes à vérifier](docs/captures/investigation.webp)

Les courriels se lisent avec leur date, leurs correspondants et la boîte d'où ils viennent.

![Les courriels échangés avec « spy »](docs/captures/courriels.webp)

Un document est reconnu à son contenu, pas à son nom : ce calendrier et ce film sont un document Word et un classeur
Excel, effacés, retrouvés dans une copie gardée par Windows.

![Documents confidentiels renommés, puis effacés](docs/captures/faux-noms.webp)

Un lien rapproche deux preuves et n'a pas de note : c'est l'image en haut de cette page. Il montre ce qui l'appuie et ce
qui le fragilise, puis l'analyste le confirme ou le rejette, avec un motif gardé au journal.

Une question en français remplit des filtres visibles, à relire avant de s'y fier. Ici, elle retrouve un courriel
effacé.

![Recherche : la question est traduite en type, texte et dates](docs/captures/recherche.webp)

### 3. Rapport : écrire ce qui est prouvé

Chaque phrase garde le chemin jusqu'à ses preuves. Une valeur absente des constats cités est signalée.
Un responsable valide.

![Rapport de l'affaire : chaque fait renvoie à ses constats](docs/captures/rapport.webp)

<details>
<summary><strong>Autres écrans</strong> : tableau de bord, attaque d'un serveur, dates, pistes, journal, thème clair</summary>

**Tableau de bord** : l'affaire à reprendre, l'état des autres et le travail des moteurs.

![Tableau de bord](docs/captures/tableau-de-bord.webp)

**Attaque d'un serveur** : une seconde affaire, avec 599 journaux Windows et une capture réseau, tous publics. Les 5 755 alertes graves
sont réunies en 268 types.

![Alertes graves d'un serveur attaqué, réunies par type](docs/captures/alertes.webp)

**Par date** : les constats de toutes les preuves, dans l'ordre. Ici, les quatre minutes autour d'un envoi de liens
Google Drive.

![Quatre minutes de l'affaire, constat par constat](docs/captures/chronologie.webp)

**Pistes** : des vérifications proposées par des règles fixes. Une piste est une question : elle n'entre
pas dans le rapport.

![Pistes : faux noms, compte en ligne et courriels effacés](docs/captures/pistes.webp)

**Journal** : chaque entrée porte l'empreinte de la précédente. En retirer ou en changer une se voit au
contrôle.

![Journal d'une affaire](docs/captures/journal.webp)

**Thème clair** : le même écran des liens, de jour.

![Liens entre les preuves, en thème clair](docs/captures/theme-clair.webp)

</details>

## Installation

### Avec Docker et un navigateur

Il faut Docker, ouvert, avec 8 Go de mémoire, et 30 Go libres en plus de la place des preuves.

1. En haut de cette page, bouton vert « Code », puis « Download ZIP ». Décompressez le fichier. Avec Git, un `git clone` fait
   la même chose.
2. Ouvrez un terminal dans le dossier obtenu, celui qui contient `compose.yaml`.
3. Lancez :

   ```bash
   docker compose run --rm installer
   ```

La commande demande votre nom, construit la plateforme et donne un mot de passe provisoire. Ouvrez ensuite
<https://localhost:8443>. Le navigateur signale un certificat inconnu : la passerelle l'a créé elle-même. À la première
connexion, chacun choisit son mot de passe et enregistre un code à usage unique dans une application de son téléphone.

Internet sert à l'installation, puis seulement à télécharger d'autres tables de symboles de Windows. L'arrêt, la relance et
les sauvegardes sont dans le [guide d'installation](deploiement/README.md#en-une-commande), avec
l'[installation à la main](deploiement/README.md#à-la-main) pour un serveur ou pour travailler sur le code.

> [!WARNING]
> `forensicx-cles.tar`, écrit dans ce dossier, contient les clés et les mots de passe des services (`deploiement/prive/`
> dans une installation à la main). Gardez-en une copie hors de la machine : sans elle, aucune preuve n'est lisible et
> aucune sauvegarde n'est utilisable.

### Avec l'application Windows

Une icône, une fenêtre, et l'installation se fait seule. Prévoyez 30 Go libres, de préférence 16 Go de
mémoire, et Internet pendant l'installation. Le [mode d'emploi](bureau/README.md) donne le détail.

| PC | Fichier | À installer avant |
| --- | --- | --- |
| Windows 10 ou 11 | `FORENSIC-X-…-installation.exe` | Rien à partir de la version 1.1.0. La 1.0.1 a besoin de Docker Desktop |

Les fichiers publiés sont dans les [versions](https://github.com/realtidiane/forensic-x/releases) du dépôt. Le programme n'est
pas signé : Windows le signale à l'ouverture.

### Où elle a été essayée

| Système | Ce qui a été vérifié |
| --- | --- |
| Ubuntu 26.04 avec Docker Engine | Le système de référence : installation complète, tous les moteurs, sauvegarde, restauration et changement de serveur |
| Windows avec Docker Desktop et l'Ubuntu de WSL 2 | Reprise des données d'Ubuntu, moteurs et parcours complet depuis l'interface. Le redémarrage du PC n'a pas été essayé |
| Installation en une commande, sous Linux | Depuis une archive du code : installation, alertes dans le navigateur, arrêt, relance, sauvegarde et reprise après une coupure. Pas encore essayée sous Windows |
| Mac à puce Apple | En émulation seulement : construction de toutes les images, analyses des journaux, du réseau et de la mémoire. Pas encore essayée sur un vrai Mac |
| Application Windows 1.1.0, moteur intégré | Sur un PC Windows 11 : installation neuve, analyses, réouverture, sauvegarde et restauration. Pas encore essayés : le fichier d'installation lui-même, un PC sans Docker, Windows 10 |

<details>
<summary><strong>Précautions sous Windows, avec Docker et un navigateur</strong></summary>

- Pour une installation à la main, lancez les commandes dans le terminal Ubuntu de WSL, et gardez le code et les données dans le disque
  d'Ubuntu (`~/…`), pas sous `/mnt/c`.
- Limitez la taille du disque de WSL. La plateforme lit la place libre de ce disque virtuel, pas celle de
  `C:` : elle peut donc accepter une preuve que `C:` n'a plus la place de recevoir.
- Avec Docker Desktop, `sudo` devant `docker` est en général inutile.
- L'analyse de la mémoire y est lente : environ 5 minutes pour une capture de 2 Go lors de l'essai.

</details>

## Premiers pas

Une personne seule peut réunir sur un compte les rôles de responsable, de gardien et d'analyste. Le compte administrateur,
lui, ne voit aucune affaire : c'est le premier compte que crée l'application Windows.

1. Le responsable **ouvre une affaire** et y donne accès à son équipe.
2. Le gardien **dépose la preuve**. Elle est chiffrée, relue, et son empreinte SHA-256 est inscrite.
3. L'analyste **crée une copie de travail** et lance l'analyse. L'original n'est jamais analysé.
4. Il lit les résultats, **confirme ou rejette les liens**, puis cite des constats dans le rapport.
5. Le responsable **valide le rapport**, une page qui s'ouvre sans réseau et s'imprime en PDF.

| Rôle | Peut |
| --- | --- |
| Responsable | Ouvrir et clôturer une affaire, y donner accès, valider le rapport |
| Gardien | Déposer et vérifier les preuves de ses affaires, contrôler le registre |
| Analyste | Créer les copies de travail de ses affaires et les analyser |
| Auditeur | Lire toutes les affaires et contrôler le registre |
| Administrateur | Gérer les comptes et surveiller le système, sans accès aux affaires |

La suite est dans le [guide d'installation et d'exploitation](deploiement/README.md) :
[mise à jour](deploiement/README.md#mise-à-jour), [sauvegarde](deploiement/README.md#sauvegarde),
[changement de serveur](deploiement/README.md#changer-de-serveur) et
[passage aux vraies affaires](deploiement/README.md#passer-des-essais-aux-vraies-affaires).

## Architecture

```mermaid
flowchart TB
    N["Navigateur"] -->|"HTTPS, port 8443"| P["Passerelle et interface"]
    P --> K["Keycloak<br/>comptes et second facteur"]
    P --> R["Registre<br/>accès, journal, scellés"]
    P --> Y["Noyau<br/>analyses, liens, rapport"]
    P --> A["Administration<br/>comptes, état du système"]
    A --> K
    A --> R
    A --> Y
    Y -->|"droits et journal"| R
    R --> C[("Coffre<br/>originaux chiffrés")]
    R -->|"déchiffre une copie"| T[("Copies de travail")]
    Y <-->|"demandes et résultats, par dossiers"| M["Moteurs d'analyse<br/>aucun réseau"]
    T -->|"lecture seule"| M
```

- **Originaux chiffrés** en AES-256-GCM. Aucune adresse de l'API ne rend le contenu d'une preuve.
- **Journal chaîné et scellé.** La tête du journal est signée. Gardez ces scellés sur un support
  externe : un retour en arrière de la base se voit alors au démarrage.
- **Moteurs sans réseau.** Chacun a son conteneur, sans connexion, même interne. Une preuve piégée qui en
  prendrait le contrôle ne trouverait ni base, ni coffre. Leurs résultats sont lus comme hostiles.
- **Accès jugés à un seul endroit**, le registre. Mot de passe et code à usage unique sont exigés ; le code ne l'est plus pendant 30 jours sur un appareil de confiance, sauf pour l'administrateur.
- **Fermée par défaut.** La plateforme n'écoute que sur la machine où elle est installée.

Les raisons de ces choix sont dans le [journal des décisions](docs/decisions.md).

## Limites connues

- **Un résultat est un indice.** Une alerte ou un lien peut être faux, et une absence de résultat ne
  prouve rien. Les règles de liens ont été réglées sur un seul cas public d'attaque.
- **Pistes** : dix règles seulement. Trois n'ont été essayées que sur des affaires inventées, les quatre sur les
  documents et courriels sur quelques cas publics, celle du support formaté sur une seule vraie clé.
- **Mémoire** : Windows seulement. Une capture brute coupée ne se détecte pas.
- **Disque** : les volumes BitLocker, LUKS, LVM et APFS, et les images AD1, L01, Ex01 et AFF, ne sont pas lus.
- **Courriels** : les boîtes Outlook Express (DBX) et Lotus Notes ne sont pas lues.
- **Téléphones et cloud** : la plateforme lit les bases et sauvegardes d'un téléphone et les exports Google
  Takeout, mais n'extrait rien d'un appareil. Les sauvegardes chiffrées ne sont pas lues.
- **Images et documents numérisés** : leur texte n'est pas reconnu.
- **Une seule analyse à la fois**, pour ménager la mémoire de la machine.
- **Journal définitif** : une affaire d'essai ne s'efface pas. Il faut repartir d'une plateforme vide
  avant de vraies affaires.

## Développement

| Dossier | Contenu |
| --- | --- |
| [`registre/`](registre/README.md) | Preuves, coffre chiffré, journal chaîné, scellés, API |
| [`noyau/`](noyau/README.md) | Analyses, constats, liens, pistes, recherche et rapport |
| [`administration/`](administration/README.md) | Comptes, sessions et état du système |
| `interface/` | Interface web, en React et TypeScript |
| `moteurs/` | Un dossier par moteur, tous au [même format d'échange](docs/format-analyses.md) |
| [`deploiement/`](deploiement/README.md) | Installation, sauvegarde et essai complet |
| [`bureau/`](bureau/README.md) | Application Windows : installeur, démarrage et fenêtre |
| [`installation/`](deploiement/README.md#en-une-commande) | Installation en une commande, avec Docker seul |
| `outils/` | Contrôle du dépôt, vérifications sans GitHub, bancs de mesure |
| [`docs/`](docs/decisions.md) | Décisions, plans de chaque phase et mesures |

Avant le premier envoi, activez le contrôle qui refuse preuves, clés et gros fichiers :

```bash
git config core.hooksPath .githooks
```

Pour vérifier un changement, avec Docker et 30 Go libres, sans toucher à une plateforme déjà installée :

```bash
outils/verification/verifier.sh changes       # ce que la branche peut casser, et l'installation complète
outils/verification/verifier.sh plaso noyau   # une partie
outils/verification/verifier.sh               # tout : plus d'une heure
```

Pour un changement d'interface, les règles visuelles et les contrôles sont écrits dans deux Skills de Claude Code :
[`forensicx-design-review`](.claude/skills/forensicx-design-review/SKILL.md) et
[`forensicx-visual-qa`](.claude/skills/forensicx-visual-qa/SKILL.md). Le second ouvre chaque écran dans les deux
thèmes et trois tailles.

Sur GitHub, les essais courts suivent chaque envoi. Les longs attendent l'étiquette `avant-fusion`.

## Licences et crédits

FORENSIC-X est un code propriétaire à usage interne. Les outils qu'elle lance gardent leur propre
licence. **Avant de la fournir à un tiers**, faites relire en particulier Volatility 3 (VSL 1.0),
Hayabusa (RPL 1.5) et les règles YARA, dont certaines n'ont pas de licence déclarée. L'adaptateur de
Volatility 3 est aussi copié à part, dans le dépôt privé `forensic-x-volatility`.

Données publiques visibles dans les captures : le cas « Data Leakage » du NIST (CFReDS) et les journaux
`hayabusa-sample-evtx`, du projet Hayabusa.
