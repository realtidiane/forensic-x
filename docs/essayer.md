# Essayer FORENSIC-X et donner son avis

Pour quelqu'un qui découvre l'application : l'installer avec Docker, l'ouvrir dans son navigateur, mener une petite enquête
d'entraînement, puis dire ce qu'il en pense. Comptez 10 minutes à une heure d'installation, sans rester devant, puis 30 minutes.

<!-- Vidéo guide : mettre son lien ici quand elle est en ligne, et dans le README. -->

> [!IMPORTANT]
> **Données d'entraînement seulement.** La plateforme n'a pas encore servi sur une affaire réelle, et ce qu'on y dépose
> ne s'efface pas un par un : son journal est fait pour tout garder.

## 1. Préparer l'ordinateur

- **Docker**, installé et ouvert : [Docker Desktop](https://docs.docker.com/get-started/get-docker/) sous Windows et Mac, ou
  Docker Engine avec Compose sous Linux. Rien d'autre n'est à installer.
- 30 Go libres, 8 Go de mémoire pour Docker (Docker Desktop : Settings > Resources) et Internet pendant l'installation.
- Un téléphone avec une application de codes, comme Google Authenticator ou Microsoft Authenticator.

Cette installation a été essayée en entier sous Linux. Pour les Mac à puce Apple, elle a été corrigée et ses programmes
essayés en émulation, pas encore sur un vrai Mac. Sous Windows, elle ne l'a pas encore été. Si elle s'arrête, le message
affiché est déjà un avis utile.

## 2. Installer et se connecter

1. Sur la [page du dépôt](https://github.com/realtidiane/forensic-x), cliquez sur le bouton vert « Code », puis « Download
   ZIP ». Décompressez le fichier. Le dépôt est privé : si la page est introuvable, connectez-vous à GitHub avec le compte
   qui a reçu l'accès.
2. Ouvrez un terminal dans le dossier `forensic-x-main` : PowerShell sous Windows, Terminal sur Mac ou Linux. C'est le bon
   dossier s'il contient `compose.yaml` ; Windows en crée parfois deux l'un dans l'autre.
3. Lancez :

   ```bash
   docker compose run --rm installer
   ```

4. Répondez aux questions : identifiant, prénom, nom, courriel. Pour l'analyse de la mémoire, gardez « non » : cet essai n'en
   a pas besoin. L'installation continue seule. Coupée, elle reprend avec la même ligne.
5. À la fin, notez le mot de passe provisoire : il n'est montré qu'une fois.
6. Ouvrez <https://localhost:8443> dans votre navigateur. Il dit que la connexion n'est pas privée : c'est normal, la plateforme
   a créé son certificat sur votre ordinateur. Continuez.
7. Entrez l'identifiant et le mot de passe provisoire, choisissez le vôtre, puis scannez le code avec le téléphone.

Votre compte réunit les rôles de responsable, de gardien et d'analyste. Dans une équipe, ils vont à des personnes
différentes.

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

Dans le même dossier :

| Pour | Commande |
| --- | --- |
| Arrêter, sans rien perdre | `docker compose run --rm installer arreter` |
| Reprendre | `docker compose run --rm installer relancer` |

Pour effacer l'essai, **preuves et comptes compris**, lancez ces lignes l'une après l'autre, puis supprimez le dossier :

```bash
docker compose -p forensicx down -v --rmi all
docker rm forensicx-installation-garde
docker volume rm forensicx-installation
docker rmi forensicx-installateur forensicx-installation-outil
```

## Autre choix : l'application Windows ou Ubuntu

Elle installe la même plateforme sans terminal et l'ouvre dans sa propre fenêtre : voyez son
[mode d'emploi](../bureau/README.md). Son premier compte est celui de l'administrateur, qui ne voit aucune affaire :
créez-y un second compte avec les rôles responsable, gardien et analyste, puis reprenez à l'étape 3.

Ce que l'application ne sait pas encore faire est dans les [limites connues](../README.md#limites-connues).
