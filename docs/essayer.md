# Essayer FORENSIC-X et donner son avis

Pour quelqu'un qui découvre l'application : l'installer, mener une petite enquête d'entraînement, puis dire ce qu'il en
pense. Comptez environ une heure d'installation, sans rester devant, puis 30 minutes.

> [!IMPORTANT]
> **Données d'entraînement seulement.** La plateforme n'a pas encore servi sur une affaire réelle, et ce qu'on y dépose
> ne s'efface pas un par un : son journal est fait pour tout garder.

## 1. Installer

Un téléphone avec une application de codes, comme Google Authenticator ou Microsoft Authenticator, est nécessaire dans tous
les cas.

### Sur un Mac

Il n'y a pas d'application pour Mac : la plateforme s'installe avec Docker et s'ouvre dans le navigateur.
**Sur une puce Apple (M1 et suivantes), l'installation échoue encore**, car deux moteurs d'analyse ne s'y construisent pas.
Sur un Mac Intel, elle n'a pas été essayée. Attendez que cette page dise le contraire avant de commencer.

### Sous Windows

Il faut un PC Windows 10 (version 2004) ou 11 en 64 bits, 30 Go libres, de préférence 16 Go de mémoire, et Internet pendant
l'installation.

1. Ouvrez `FORENSIC-X-…-installation.exe`. Le programme n'est pas signé et Windows le signale : « Informations
   complémentaires », puis « Exécuter quand même ». Si « Smart App Control » est activé, Windows le bloque.
2. Si la fenêtre propose « Préparer Windows », acceptez, laissez le PC redémarrer, puis rouvrez FORENSIC-X.
3. Donnez votre nom pour le premier compte. La case « Analyser aussi la mémoire de PC Windows » est inutile pour cet
   essai : la décocher évite 800 Mo de téléchargement.
4. Notez le mot de passe provisoire : il n'est montré qu'une fois. Enregistrez aussi la copie des clés.

La version 1.0.1 a besoin de Docker Desktop, installé et ouvert avant elle. À partir de la 1.1.0, rien d'autre n'est à
installer. Sous Ubuntu, voyez [Sous Linux](../bureau/README.md#sous-linux).

## 2. Créer le compte de l'enquêteur

Le premier compte est celui de l'administrateur. **Il gère les comptes et ne voit aucune affaire** : c'est voulu.

1. Connectez-vous, choisissez votre mot de passe et scannez le code avec le téléphone.
2. « Créer un compte » : un autre identifiant, et les trois rôles **responsable**, **gardien** et **analyste**. Dans une
   équipe, ces rôles vont à des personnes différentes ; seul, un compte suffit.
3. Notez son mot de passe provisoire, déconnectez-vous, puis connectez-vous avec ce compte.

## 3. Mener une petite enquête

Téléchargez [ces journaux Windows d'entraînement](https://codeload.github.com/Yamato-Security/hayabusa-sample-evtx/zip/refs/heads/main)
(9 Mo), publiés par les auteurs d'Hayabusa. Ne décompressez pas l'archive. Ce sont des traces d'attaques, pas des
programmes, mais un antivirus peut les signaler.

1. « Ouvrir une affaire » : une référence et un intitulé inventés.
2. **Preuves**, « Déposer une preuve » : choisissez l'archive `.zip` et remplissez la fiche avec des valeurs inventées.
   L'original est chiffré et son empreinte inscrite.
3. « Copier et analyser » : gardez les analyses cochées et suivez leur avancement. Cela prend plusieurs minutes.
4. **Investigation** : lisez les alertes les plus graves et leur explication. Dans « Par date », tracez un cadre sur la
   frise pour ne garder qu'une période.
5. Sur un constat qui compte, « Citer dans le rapport », et écrivez une phrase.
6. **Rapport** : validez, puis téléchargez le rapport. Il s'ouvre dans un navigateur.
7. « Journal » : tout ce que vous venez de faire y est.

## 4. Donner son avis

Le plus utile est ce qui vous a arrêté ou surpris, même un détail. Une capture d'écran aide beaucoup.

1. L'installation est-elle allée au bout sans aide ? Sinon, à quel message s'est-elle arrêtée ?
2. À quel moment n'avez-vous pas su quoi faire ensuite ?
3. Avez-vous compris les alertes et leur explication ?
4. Quel mot ou quel écran vous a paru obscur, ou de trop ?
5. Que manque-t-il pour que vous vous en serviez, ou la conseilliez ?
6. Feriez-vous confiance au rapport ? Pourquoi ?

## Retirer l'application

Paramètres > Applications retire la fenêtre. La plateforme reste sur le PC et prend de la place. Pour l'effacer avec
**tout ce qu'elle contient**, dans une invite de commandes : `wsl --unregister FORENSIC-X`. Avec Docker Desktop ou sous
Linux, voyez [où sont les données](../bureau/README.md#ce-quil-faut-savoir).

Ce que l'application ne sait pas encore faire est dans les [limites connues](../README.md#limites-connues).
