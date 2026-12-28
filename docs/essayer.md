# Essayer FORENSIC-X et donner son avis

Pour quelqu'un qui découvre l'application : l'installer avec Docker, l'ouvrir dans son navigateur, mener une petite enquête
d'entraînement, puis dire ce qu'il en pense. Comptez jusqu'à une heure d'installation, sans rester devant, puis 30 minutes.

> [!IMPORTANT]
> **Données d'entraînement seulement.** La plateforme n'a pas encore servi sur une affaire réelle, et ce qu'on y dépose
> ne s'efface pas un par un : son journal est fait pour tout garder.

## 1. Préparer l'ordinateur

- **Docker**, installé et ouvert : [Docker Desktop](https://docs.docker.com/get-started/get-docker/), ou Docker Engine avec
  Compose sous Linux.
- **Python 3.10** ou plus récent.
- 30 Go libres, de préférence 16 Go de mémoire, et Internet pendant l'installation.
- Un téléphone avec une application de codes, comme Google Authenticator ou Microsoft Authenticator.

Sous Windows, tapez les commandes dans le terminal Ubuntu de WSL et gardez le dossier dans `~`, pas sous `/mnt/c`.
Limite connue : sur un Mac à puce Apple, l'installation échoue encore.

## 2. Installer et se connecter

Dans un terminal, dans le dossier où se trouve l'archive reçue :

```bash
tar -xzf FORENSIC-X-essai.tar.gz
cd forensic-x/deploiement
./gerer.py preparer                          # une seule fois
docker compose up -d --build --wait          # le plus long ; sous Linux, ajoutez sudo devant si Docker le demande
./gerer.py creer-compte awa Awa Ndiaye awa@exemple.sn responsable gardien analyste
```

Dans la dernière ligne, mettez votre identifiant, votre prénom, votre nom et votre courriel. Elle affiche un mot de passe
provisoire : notez-le. Dans une équipe, les trois rôles vont à des personnes différentes ; seul, un compte suffit.

Ouvrez ensuite <https://localhost:8443> dans votre navigateur.

1. Il signale un certificat inconnu : c'est normal, la plateforme l'a créé elle-même sur votre ordinateur. Continuez.
2. Entrez l'identifiant et le mot de passe provisoire, choisissez le vôtre, puis scannez le code avec le téléphone.

## 3. Mener une petite enquête

Téléchargez [ces journaux Windows d'entraînement](https://codeload.github.com/Yamato-Security/hayabusa-sample-evtx/zip/refs/heads/main)
(9 Mo), publiés par les auteurs d'Hayabusa. Ne décompressez pas l'archive. Ce sont des traces d'attaques, pas des
programmes, mais un antivirus peut les signaler.

1. « Ouvrir une affaire » : une référence et un intitulé inventés. L'écran **Preuves** s'ouvre.
2. « Déposer une preuve » : choisissez l'archive `.zip`. La fiche demande qui l'a remise, où, quand, comment et pourquoi :
   mettez des valeurs inventées. L'original est chiffré et son empreinte inscrite.
3. « Copier et analyser » : gardez les deux analyses cochées, écrivez un motif, puis « Copier et lancer ». Comptez environ
   3 minutes pour la première et 7 de plus pour la seconde. Vous pouvez continuer dès que la première est finie.
4. **Investigation** : lisez les alertes les plus graves et leur explication. Il y en a plus de 5 000, réunies par type :
   quelques-unes suffisent. Dans « Par date », tracez un cadre sur la frise pour ne garder qu'une période.
5. Sur un constat qui compte, « Citer dans le rapport », puis « Partir du texte des constats » et « Ajouter au rapport ».
6. **Rapport** : « Valider le rapport », avec un motif, puis téléchargez-le. Il s'ouvre dans un navigateur.
7. « Journal » : tout ce que vous venez de faire y est.

## 4. Donner son avis

Le plus utile est ce qui vous a arrêté ou surpris, même un détail. Une capture d'écran aide beaucoup.

1. L'installation est-elle allée au bout sans aide ? Sinon, à quel message s'est-elle arrêtée ?
2. À quel moment n'avez-vous pas su quoi faire ensuite ?
3. Avez-vous compris les alertes et leur explication ?
4. Quel mot ou quel écran vous a paru obscur, ou de trop ?
5. Que manque-t-il pour que vous vous en serviez, ou la conseilliez ?
6. Feriez-vous confiance au rapport ? Pourquoi ?

## Arrêter, reprendre, effacer

Dans le dossier `forensic-x/deploiement` :

| Pour | Commande |
| --- | --- |
| Arrêter, sans rien perdre | `docker compose stop` |
| Reprendre | `docker compose up -d --wait` |
| Effacer l'essai, **preuves et comptes compris** | `docker compose down -v --rmi all`, puis supprimez le dossier `forensic-x` |

## Autre choix : l'application Windows ou Ubuntu

Elle installe la même plateforme sans terminal et l'ouvre dans sa propre fenêtre : voyez son
[mode d'emploi](../bureau/README.md). Son premier compte est celui de l'administrateur, qui ne voit aucune affaire :
créez-y un second compte avec les rôles responsable, gardien et analyste, puis reprenez à l'étape 3.

Ce que l'application ne sait pas encore faire est dans les [limites connues](../README.md#limites-connues).
