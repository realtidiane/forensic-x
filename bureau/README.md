# Application de bureau

Pour [Windows](#installer-sur-un-pc) et pour [Ubuntu ou Debian](#sous-linux). Pour toute machine qui a Docker, Mac compris, la
plateforme [s'installe en une commande](../deploiement/README.md) et s'ouvre dans le navigateur, sans application.

FORENSIC-X comme une application Windows complète : un installeur, une icône, une fenêtre. Rien d'autre à installer. Le
moteur qui fait tourner la plateforme est livré avec, dans un petit Linux que Windows garde à part (WSL 2). L'interface,
les comptes et les preuves sont les mêmes qu'avec l'[installation à la main](../deploiement/README.md), et
<https://localhost:8443> marche aussi dans un navigateur, tant que la fenêtre est ouverte.

## Installer sur un PC

Il faut Windows 10 (version 2004) ou 11 en 64 bits, 30 Go libres en plus des preuves, et de préférence 16 Go de mémoire :
WSL en donne la moitié à la plateforme.

1. Téléchargez `FORENSIC-X-…-installation.exe` depuis les versions publiées du dépôt, et ouvrez-le. Il ne demande pas
   de droits d'administrateur.
2. Si WSL manque, la fenêtre propose « Préparer Windows ». Un administrateur du PC donne son accord une fois, puis le PC
   redémarre. Windows 11 a souvent déjà WSL.
3. Donnez le nom du premier administrateur. La fenêtre construit la plateforme sur le PC : Internet est nécessaire à ce
   moment, et seulement là. Comptez 10 à 25 minutes avec une bonne connexion, une heure sinon. Une installation coupée
   reprend où elle en était.
4. Notez le mot de passe provisoire, puis enregistrez la copie des clés hors du PC. Sans elle, une panne du PC rend les
   preuves illisibles.

**Un PC qui a déjà Docker Desktop** continue de l'utiliser, et la fenêtre ouvre la plateforme qui s'y trouve. Pour
installer quand même le moteur intégré, lancez `FORENSIC-X.exe --integre`. Il faut d'abord arrêter l'autre plateforme :
les deux prennent la même adresse. Vos affaires n'y passent pas seules, voyez [Remplacer un PC](#remplacer-un-pc).

Chaque PC a sa propre plateforme : ses comptes, ses preuves, son registre, ses clés. L'installeur ne contient aucune clé.
Si la plateforme est déjà installée depuis le dépôt, la fenêtre l'ouvre et ne l'installe pas.

Une version plus récente de l'installeur remplace la fenêtre. **Elle ne met pas encore à jour une plateforme déjà
installée.** Paramètres > Applications retire la fenêtre ; la plateforme et ses preuves restent sur le PC.

## Ce qu'il faut savoir

- **Fermer la fenêtre n'arrête pas une analyse.** Le moteur intégré attend la fin des analyses, des sauvegardes et des
  pages ouvertes dans un navigateur. Une minute après, il s'arrête et rend la mémoire à Windows. La prochaine ouverture
  le relance, en une minute environ. Avec Docker Desktop, rien ne s'arrête. Si un dépôt de preuve est en
  cours, la fenêtre prévient avant de se fermer, car l'envoi serait interrompu.
- **Une plateforme arrêtée exprès n'est pas relancée seule.** Une sauvegarde de migration laisse l'ancien serveur
  arrêté : le relancer sans le vouloir donnerait deux registres différents. La fenêtre demande d'abord.
- **C'est un nouvel appareil pour la connexion.** La première fois, le code du téléphone est demandé ; cochez
  « Faire confiance à cet appareil » pour ne plus le taper. La session n'est pas partagée avec
  le navigateur, et fermer la fenêtre la termine : le mot de passe est redemandé.
- **Pas d'avertissement de certificat.** La fenêtre lit dans le moteur le certificat public de la passerelle et n'accepte
  que lui. Un autre programme qui prendrait la même adresse est refusé. Rien n'est ajouté aux certificats de Windows.
- **Rien ne part chez Microsoft depuis la fenêtre** par SmartScreen ni par les rapports de panne : les deux sont
  coupés, car ils pourraient contenir l'empreinte d'un fichier exporté ou un nom d'affaire. L'antivirus de Windows garde
  ses propres réglages.
- **Le programme n'est pas signé.** Téléchargé, Windows le signale : « Informations complémentaires », puis
  « Exécuter quand même ». Si « Smart App Control » est activé sur le PC, Windows le bloque sans choix possible.

L'appareil de confiance et la place de la fenêtre sont dans `%LOCALAPPDATA%\FORENSIC-X`.

La plateforme est dans le Linux `FORENSIC-X`, un seul fichier : `%LOCALAPPDATA%\FORENSIC-X\linux\ext4.vhdx`. Il grossit
avec les preuves et ne rétrécit pas seul. **`wsl --unregister FORENSIC-X` efface tout, preuves comprises.** Ce Linux et ceux
des autres programmes partagent le réseau de WSL : un second moteur Docker installé à la main dans un autre Linux du même
PC peut gêner celui-ci. Docker Desktop, lui, a son propre réseau.

Avec Docker Desktop, la plateforme est dans le volume Docker `forensicx-installation`, et ses bases dans les volumes
`forensicx_*`. **« Reset to factory defaults » ou « Clean / Purge data » dans Docker Desktop effacent tout, preuves
comprises.** Les scellés y sont aussi : pour une affaire réelle, gardez-en une copie ailleurs avec une sauvegarde.

Dans une invite de commandes, avec la fenêtre ouverte :

```bat
cd %LOCALAPPDATA%\Programs\FORENSIC-X
forensicx sauvegarde creer E:\sauvegarde
forensicx gerer lister-comptes
forensicx symboles
```

`gerer` et `sauvegarde` sont les commandes décrites dans l'[installation](../deploiement/README.md). La copie des clés
n'est pas dans la sauvegarde. `symboles` télécharge les tables de Windows, si l'installation n'a pas pu le faire : sans
elles, la mémoire d'un PC ne s'analyse pas.

## Remplacer un PC

Il faut une sauvegarde **et** la copie des clés de l'ancien PC. L'une sans l'autre ne rend aucune preuve.

1. Installez FORENSIC-X sur le nouveau PC. Sur l'écran où vous donnez le nom de l'administrateur, choisissez « Reprendre
   ses clés » et ouvrez la copie (`forensicx-cles.tar`).
2. Avant d'ouvrir la moindre affaire, dans une invite de commandes :

   ```bat
   cd %LOCALAPPDATA%\Programs\FORENSIC-X
   forensicx sauvegarde restaurer E:\sauvegarde
   ```

Les comptes de l'ancien PC remplacent alors celui de l'installation. La commande refuse une sauvegarde faite avec d'autres
clés, et un registre qui contient déjà quelque chose. Les copies de travail ne sont pas dans la sauvegarde : avant de
relancer une analyse, détruisez celle qui s'affiche encore, puis « Copier et analyser ». L'ancien PC ne doit plus servir : deux registres divergeraient.

## Sous Linux

Pour Ubuntu 24.04 ou plus récent, sur un PC à processeur Intel ou AMD, avec
Docker Engine. Le moteur n'est pas livré avec : `apt` installe celui d'Ubuntu en même temps, s'il manque. Mêmes besoins,
même installation et mêmes règles que sous Windows avec Docker Desktop, sauf ceci :

```bash
sudo apt install ./FORENSIC-X-…-linux-amd64.deb      # l'icône FORENSIC-X arrive dans le menu
sudo usermod -aG docker $USER                        # si la fenêtre le demande ; puis redémarrez
```

- Le groupe `docker` donne à votre compte tous les droits sur le PC. C'est le prix d'une fenêtre qui installe la
  plateforme sans mot de passe à chaque fois.
- Le paquet n'est pas signé. Comparez son empreinte (`sha256sum`) à celle de la page de téléchargement.
- Les commandes sont les mêmes, sans changer de dossier : `forensicx sauvegarde creer /media/cle/sauvegarde`,
  `forensicx gerer lister-comptes`, `forensicx symboles`. Sans argument, `forensicx` ouvre la fenêtre.
- L'appareil de confiance et la place de la fenêtre sont dans `~/.config/FORENSIC-X`.
- `sudo apt remove forensicx` retire la fenêtre ; la plateforme et ses preuves restent dans Docker.
- Docker « rootless » n'est pas pris en charge. Docker Desktop pour Linux n'a pas été essayé.

La fenêtre est faite avec Electron, car Linux n'a pas l'équivalent de WebView2 : le même moteur d'affichage que sous
Windows, livré dans le paquet. Il ne montre que la plateforme de ce PC, mais ses correctifs de sécurité n'arrivent
qu'avec une nouvelle version du paquet. Ce qui démarre et installe la plateforme est le même code que sous Windows
(`src/`), dans un petit programme que la fenêtre lance (`linux/Coeur.csproj`).

## Construire l'installeur

À la racine du dépôt, avec Docker :

```bash
docker build -f bureau/Dockerfile -o bureau/sortie .          # Windows
docker build -f bureau/linux/Dockerfile -o bureau/sortie .    # Ubuntu et Debian
```

`Dockerfile.dockerignore` et `paquet/plateforme.sh` écartent les clés, les réglages et les données de ce PC. Construisez
quand même une version à publier depuis un clone neuf.

## Essais

```bash
cd bureau
paquet/assembler.sh /tmp/essai essais/plateforme       # version d'essai : fausse plateforme, port 18443 ; MOTEUR=dossier de systeme.tar.gz
cd essais
dotnet run -- /tmp/essai/contenu/plateforme            # démarrage, installation, coupures, certificats
node ecrans.mjs /tmp/essai/contenu /tmp                # les écrans, sans Windows
```

Le moteur intégré s'essaie aussi sans Windows, en root. `wsl-faux` tient lieu de WSL :

```bash
docker build -f bureau/Dockerfile --target linux -t forensicx-linux .   # à la racine du dépôt
# Deux moteurs sur le même réseau se gênent : celui de la machine tourne ici sans le sien.
dockerd --bridge=none --iptables=false --ip6tables=false &
cd bureau/essais
export FAUX_WSL=/tmp/faux-wsl FORENSICX_VEILLE=1 DOCKER_HOST=unix:///tmp/faux-wsl/docker.sock   # dossier à créer par l'essai
dotnet run -- /tmp/essai/contenu/plateforme
```

La version d'essai (`/tmp/essai/contenu/FORENSIC-X.exe`) s'installe sous Windows à côté de la vraie plateforme sans y
toucher : autre projet, autre port, autre dossier. À essayer aussi sous Windows : ouverture à froid et à chaud, connexion,
téléchargement d'un export, fermeture pendant un dépôt, second double-clic, Docker fermé pendant l'utilisation.

Pour Linux, avec le SDK .NET 10, Node.js et Playwright, sur un PC de test :

```bash
cd bureau
linux/assembler.sh /tmp/essai essais/plateforme
sudo apt install /tmp/essai/FORENSIC-X-essai-*.deb
xvfb-run node essais/linux.mjs /tmp                    # la vraie fenêtre, de l'installation à l'arrêt
```

L'essai suppose qu'aucune version d'essai n'est déjà installée dans Docker.
