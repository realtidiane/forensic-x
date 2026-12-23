# Journal des décisions

| Date | Décision | Raison |
| --- | --- | --- |
| 2026-12-22 | Claude relit et fusionne les lots prévus par le dossier validé | Demande du responsable ; il garde l'irréversible, ses données, les dépenses et le périmètre |
| 2026-12-22 | Coffre en fichiers chiffrés au lot 1, derrière une interface remplaçable | Vérifiable sans service supplémentaire ; SeaweedFS est essayé au lot 3 |
| 2026-12-22 | Relecture du lot 1 : une copie n'est détruite que dans son propre dossier | Un emplacement modifié dans la base pouvait faire supprimer un original |
| 2026-12-22 | Relecture du lot 1 : le contrôle lit la base dans une seule vue | Un dépôt simultané était signalé à tort comme une anomalie |
| 2026-12-22 | Le registre vérifie lui-même les jetons, les rôles et l'accès à l'affaire | Un noyau intermédiaire n'a pas d'utilité avant les analyses de la phase 2 |
| 2026-12-22 | Mot de passe et code à usage unique exigés par le parcours de connexion de Keycloak | Le réglage d'origine n'exige plus de code si la personne supprime le sien |
| 2026-12-22 | Administration de Keycloak fermée sur le réseau, comptes gérés par `gerer.py` sur le serveur | Le compte d'administration n'a pas de second facteur |
| 2026-12-22 | Le journal garde le nom de la personne qui reçoit ou perd un accès | L'identifiant technique seul ne se lit pas dans un procès-verbal |
| 2026-12-22 | Personne ne modifie son propre nom ni ne supprime son code | Le nom figure dans le journal ; la page de compte de Keycloak est fermée |
| 2026-12-22 | Le coffre reste en fichiers chiffrés ; SeaweedFS n'est pas retenu pour l'instant | Essai de la version 4.59, réglages d'origine : le verrou S3 refuse bien la suppression, mais le port interne du service efface l'original verrouillé en une requête. Le registre détecte déjà toute perte. À revoir avec un serveur dédié |
| 2026-12-22 | Le registre se compare aux scellés à chaque démarrage et affiche une alerte | Un retour à un instantané de la machine doit se voir sans attendre un contrôle |
| 2026-12-22 | L'ouverture d'une affaire crée aussi un scellé | Sans lui, un redémarrage avant le premier dépôt déclenchait une fausse alerte |
| 2026-12-22 | Les sauvegardes ne contiennent jamais les clés | Un support volé ne doit pas suffire à lire une preuve |
| 2026-12-22 | `prive/` se garde en entier hors du PC, pas seulement les clés | Essai de restauration : sans le mot de passe d'administration d'origine, les comptes restaurés ne se gèrent plus |
| 2026-12-22 | Un moteur échange par des dossiers et n'a aucun réseau, même interne | Une preuve piégée qui prend le contrôle du moteur ne trouve ni base, ni coffre, ni service à attaquer |
| 2026-12-22 | Moteurs lancés par notre propre code plutôt que par OpenRelik au lot 1 | Un seul outil à lancer pour l'instant. OpenRelik est réévalué au lot 3, avec Hayabusa et Plaso |
| 2026-12-22 | L'adaptateur Volatility 3 est d'abord un dossier autonome de ce dépôt | Le second dépôt ne peut être créé que par le responsable. À séparer avant toute fourniture à des tiers |
| 2026-12-22 | Le noyau présente au registre le jeton de l'analyste et ne juge aucun accès | Une seule règle d'accès, à un seul endroit |
| 2026-12-22 | La demande est au journal avant de partir au moteur ; la fin l'est avec l'empreinte du manifeste | Un résultat modifié après coup ne correspond plus au journal |
| 2026-12-22 | Les fichiers d'un moteur sont lus comme hostiles : aucun lien suivi, tailles et formats limités | Une preuve piégée peut prendre le contrôle du moteur |
| 2026-12-22 | OpenRelik n'est pas retenu pour Hayabusa | Un second moteur a demandé un seul adaptateur ; OpenRelik ajouterait une base, une file et des services en réseau autour des preuves |
| 2026-12-22 | Hayabusa et ses réglages ne sont jamais modifiés ; les auteurs des règles sont affichés | Licences RPL 1.5 (publication de toute modification) et DRL 1.1 (citation des auteurs) |
| 2026-12-22 | Les alertes d'information restent dans la sortie brute ; 20 000 alertes affichées au plus, les plus graves d'abord | Sur 599 journaux d'essai, 18 420 alertes sur 32 474 sont de simples informations |
| 2026-12-22 | Le moteur vérifie lui-même qu'un journal n'est pas coupé | Hayabusa rend moins d'alertes, sans erreur : 173 au lieu de 9 668 à l'essai |
| 2026-12-22 | Une seule analyse à la fois, tous moteurs confondus | Mémoire du serveur ; deux moteurs limités à 4 Go chacun |
| 2026-12-22 | Plaso passe au lot 4 | Sa sortie ne sert qu'à la chronologie de Timesketch |
| 2026-12-22 | La chronologie est dans FORENSIC-X ; Timesketch est reporté à la phase 3 | Écart avec le dossier. Timesketch ajoute cinq services, 4,5 Go de mémoire, une base OpenSearch sans mot de passe et une seconde gestion des accès aux affaires. Les événements des journaux tiennent dans PostgreSQL. À réévaluer avec les images de disque, bien plus volumineuses ; `chronologie.plaso` est gardé et Timesketch sait le lire |
| 2026-12-22 | Une seule date par événement si les deux sont à moins d'une seconde | Windows date chaque événement deux fois ; un écart plus grand est montré |
| 2026-12-22 | `acstore` est figé à 20260411 et `psort` est lancé par notre script | `acstore` 20261220 empêche Plaso de fonctionner ; un événement contenant `%%-1` arrêtait la chronologie |
| 2026-12-22 | La chronologie ne montre que la dernière analyse de chaque preuve par outil | Une analyse refaite doublerait les événements |
| 2026-12-22 | L'empreinte d'un export est au journal avant sa remise | Une archive modifiée ou inventée se voit. Une remise sans trace est impossible |
| 2026-12-22 | L'export est refusé si un manifeste diffère de l'empreinte inscrite au journal | Un résultat changé après coup ne doit pas sortir sans alerte |
| 2026-12-22 | L'adaptateur Volatility 3 est recopié dans son propre dépôt privé, `forensic-x-volatility` ; ce dépôt garde l'original | Un tiers peut recevoir l'adaptateur sans le reste. Le retirer d'ici demanderait une clé de plus à la VM et à la CI, sans gain en usage interne. À retirer avant de fournir FORENSIC-X à des tiers |
| 2026-12-22 | L'analyse des disques se développe dans la VM, avec de petites images publiques, sans attendre le SSD | Demande du responsable. Le SSD et les supports externes concernent les vraies affaires |
| 2026-12-22 | Le moteur disque liste les fichiers et n'en extrait aucun | Un fichier extrait peut être piégé ; `tsk_recover` a eu une faille d'écriture hors du dossier (CVE-2026-40024). L'extraction attend la partie malware. Revu : les journaux Windows seuls, voir plus bas |
| 2026-12-22 | Images brutes et E01 en un morceau ; ni VMDK ni VHD | Un disque VMDK peut désigner d'autres fichiers à ouvrir, donc la copie d'une autre affaire |
| 2026-12-22 | Les dates d'un volume FAT sont marquées « heure de l'ordinateur » | FAT n'enregistre pas le fuseau ; les présenter en UTC serait faux |
| 2026-12-22 | Un fichier est dans la chronologie à sa création et à sa dernière modification ; ses autres dates sont dans sa fiche | Un fichier copié garde son ancienne date de modification : seule la création dit quand il est arrivé |
| 2026-12-22 | Le moteur lit à part les enregistrements que Plaso écarte, et les marque « hors Plaso » | 1 678 enregistrements intacts sur 14 journaux d'essai manquaient à la chronologie, dont une attaque sur le Bureau à distance. La sortie de Plaso n'est pas modifiée |
| 2026-12-22 | Le moteur mémoire construit l'index des tables de symboles à son premier démarrage et le garde sur le disque | L'index était perdu à chaque redémarrage : l'analyse suivante durait six minutes de plus et bloquait toutes les autres |
| 2026-12-22 | Une table de symboles manquante s'ajoute par une commande sur le serveur, jamais depuis un moteur | Un moteur qui lit une preuve n'a aucun réseau. Le conteneur qui télécharge la table ne voit aucune preuve |
| 2026-12-22 | Une demande qu'un moteur ne prend pas en une minute est retirée et repasse après les autres | Un moteur arrêté bloquait tous les autres. La retirer d'abord garde la règle d'une seule analyse à la fois |
| 2026-12-22 | Le moteur de chronologie vérifie lui-même que chaque journal est entier | Plaso rend ce qu'il a pu lire d'un journal coupé sans rien signaler : 1 162 dates au lieu de 4 432 à l'essai |
| 2026-12-22 | Le moteur disque compare lui-même la taille annoncée par la table et les volumes à celle de l'image | The Sleuth Kit passe sans rien signaler les partitions placées après la coupure |
| 2026-12-22 | Le moteur mémoire compare la taille d'une capture `.dmp` à celle qu'elle annonce | Volatility rend cinq processus d'une capture coupée sans rien signaler. Un format brut n'annonce pas sa taille : la coupure n'y est pas détectable |
| 2026-12-22 | L'annulation d'une analyse est au journal avant l'arrêt du moteur, avec son motif | Une analyse arrêtée sans trace pourrait cacher un résultat gênant |
| 2026-12-22 | Une analyse annulée ne garde aucun résultat, même arrivé juste avant l'arrêt | Sans manifeste inscrit au journal, rien ne l'atteste |
| 2026-12-22 | Une capture mémoire brute analysée porte toujours un avertissement sur sa taille | La coupure n'y est pas détectable ; seul l'analyste connaît la mémoire de la machine saisie |
| 2026-12-22 | Au-delà d'un million de constats, une capture réseau garde entiers ses journaux les plus courts | Sur 11 millions de paquets, les noms demandés prenaient toute la place : les pages web et les connexions n'étaient plus à l'écran |
| 2026-12-22 | Le moteur réseau résume chaque machine et chaque adresse d'Internet, sans rien deviner | Exercices publics de 2025 et 2026 : les réponses étaient dans les journaux, mais dispersées. Deux serveurs pirates n'avaient aucun nom, et le nom complet de la victime n'était pas lu par Zeek |
| 2026-12-22 | Le moteur mémoire reconnaît un processus à son PID, son nom et sa date de création, plus à son adresse | Sur la mémoire publique d'un serveur Windows 2012, 72 processus sur 112 étaient signalés à tort « absents de la liste active » : la recherche donne une adresse physique, la liste une adresse virtuelle |
| 2026-12-22 | Le moteur mémoire cherche aussi le code injecté (`windows.malware.malfind`) | Même exercice : le programme pirate s'était caché dans le service d'impression, et rien ne le montrait |
| 2026-12-22 | Une image E01 en plusieurs morceaux se dépose dans une archive `.zip` | FTK Imager découpe toute image de plus de 1,5 Go ; le premier vrai disque essayé était illisible. Une preuve reste un seul fichier, avec une seule empreinte, comme pour les journaux |
| 2026-12-22 | Le moteur disque sort de l'image les journaux Windows, et aucun autre fichier | Sans eux, un disque ne montrait que des noms et des dates. `icat` les lit par leur numéro et nous choisissons le nom écrit : aucun chemin de l'image ne sert |
| 2026-12-22 | Ces journaux deviennent une preuve, reliée au disque dans le journal, à la demande d'un analyste | Ils gagnent l'empreinte, le chiffrement et le contrôle des autres preuves. Le secret du noyau est exigé : personne ne peut faire passer un autre fichier pour un extrait |
| 2026-12-22 | L'horloge d'une machine se déclare sur la preuve ; seule la chronologie corrige, avec l'heure d'origine à côté | Exercice public : un serveur avançait d'une heure, et ses événements se mélangeaient à ceux du réseau. La déclaration n'existe que dans le journal, qui ne s'efface pas |
| 2026-12-22 | Le moteur de chronologie complète les archives qui ne déclarent pas leurs dossiers | Plaso en ignorait les journaux sans rien signaler |
| 2026-12-22 | Le moteur disque lit le journal des changements de NTFS (`$UsnJrnl`) | Exercice public : l'archive volée et le fichier remplacé n'avaient plus d'entrée sur le disque, mais ce journal gardait leur nom et l'heure de leur effacement. Seules les créations, les renommages et les effacements deviennent des constats |
| 2026-12-22 | Au-delà de 20 000 alertes, Hayabusa garde les règles rares en entier et limite les plus fréquentes | Exercice public à l'aveugle : 200 000 échecs de connexion cachaient un mot de passe changé, un compte ajouté aux administrateurs et une tâche suspecte |
| 2026-12-22 | Notre moteur transcrit lui-même `$UsnJrnl`, sorti par `icat` | `usnjls` lit le premier flux du fichier : sur un Windows Server 2022, ce n'était pas le bon, et il ne rendait rien sans erreur. Sur l'autre serveur essayé, les deux transcriptions sont identiques |
| 2026-12-22 | Les noms qui changent sans cesse ne gardent que leurs derniers changements | Un serveur en garde 5 millions de lignes, dont 637 000 pour un seul fichier de Windows. La transcription entière reste dans la sortie brute |
| 2026-12-22 | `psort` trie dans le dossier de travail, plus dans `/tmp` | La chronologie d'un gros serveur s'arrêtait en erreur : `/tmp` est limité à 64 Mo |
| 2026-12-22 | `psort.py` retient aussi les messages introuvables | Plaso relisait sa base pour chacun : la chronologie d'un gros serveur aurait pris des heures |
| 2026-12-22 | Une copie récupérée est réunie à l'événement s'ils sont identiques, gardée à part sinon | Plaso en retirait une au hasard : l'analyse changeait d'une fois à l'autre. Elle doit pouvoir être refaite à l'identique |
| 2026-12-22 | Le moteur disque lit lui-même les tâches planifiées et l'historique web | Sur le serveur d'essai, l'ordre d'envoyer le programme suspect à six postes et le serveur FTP de l'intrus n'étaient que là. Ces fichiers sont petits : les passer par un autre moteur demanderait une preuve extraite de plus |
| 2026-12-22 | `libesedb` lit la base d'Internet Explorer et de l'Explorateur | Déjà utilisée par Plaso, licence LGPL, livrée compilée |
| 2026-12-22 | Essais longs avant la fusion seulement, et `outils/verification/verifier.sh` pour tout jouer sans GitHub | Les 2 000 minutes gratuites de décembre ont été épuisées, dont la moitié par l'installation complète rejouée à chaque envoi |
| 2026-12-22 | Le moteur disque lit lui-même le registre de Windows, avec `libregf` | Programmes lancés, démarrages automatiques, services, comptes et clés USB n'étaient visibles nulle part. Même bibliothèque que Plaso, licence LGPL, livrée compilée |
| 2026-12-22 | Les ruches du registre ne sont pas gardées, seulement les clés lues, en texte | Celle des comptes contient les empreintes des mots de passe : une archive de sorties ou un export les aurait répandues |
| 2026-12-22 | Les derniers changements d'une ruche sont repris de ses journaux par notre code | `libregf` ne le fait pas. Sans cela, un disque saisi machine allumée perdrait ses minutes les plus récentes, sans le dire |
| 2026-12-22 | Un lien exige deux preuves différentes et un point d'appui ; il n'a pas de note | Le dossier refuse un score opaque. Sans point d'appui, tous les programmes de Windows seraient des liens |
| 2026-12-22 | Les règles de corrélation sont dans le code, pas dans une table modifiable | Écart avec le dossier. Une règle changée à l'écran changerait des liens déjà jugés ; ici, chaque changement est relu, daté et versionné |
| 2026-12-22 | L'avis sur un lien n'existe que dans le journal, avec l'empreinte du lien | Il ne s'efface pas, et on sait sur quoi il portait. Même choix que pour l'horloge |
| 2026-12-22 | Un nom de processus coupé par Windows est complété si un seul programme de l'affaire convient | La mémoire n'en garde que 14 caractères : `coreupdater.ex` n'aurait jamais rejoint son fichier. Le lien le signale |
| 2026-12-22 | L'empreinte des programmes d'un disque est calculée, sauf les bibliothèques de Windows | Sans elle, rien ne prouvait que le fichier téléchargé était celui du disque. 1 305 programmes en 67 s sur le cas 001 ; les bibliothèques ajouteraient 3,7 Go à lire |
| 2026-12-22 | Un disque et ses propres journaux ne forment pas un lien ; une adresse jointe par son nom non plus | Sur le cas 001, 38 liens proposés deviennent 15, sans perdre l'attaque. Les autres restent consultables |
