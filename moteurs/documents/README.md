# Moteur des courriels et des documents

Lit les messageries, les documents, les photos, les archives, les bases de téléphone et les traces
d'ouverture de Windows, et rend ce qu'ils contiennent au
[format commun](../../docs/format-analyses.md). Chaque fichier est lu dans un processus à part, qui
peut s'arrêter sans arrêter les autres. Rien n'est lancé : ni macro, ni script, ni programme.

**Entrée** : un seul fichier, ou une archive. Le moteur disque range dans `documents.zip` ce qu'il a
trouvé dans une image, fichiers effacés et anciennes copies de Windows compris : c'est l'entrée la
plus courante.

## Ce qui est lu

| Sorte | Formats |
| --- | --- |
| Messageries | Outlook `.pst`, `.ost`, `.msg` ; `.eml`, `.emlx`, MBOX (Thunderbird, Google Takeout) |
| Documents | Word, Excel, PowerPoint (anciens et nouveaux), OpenDocument, PDF, RTF, XPS, texte, page web |
| Photos | JPEG, PNG, TIFF, GIF, BMP, WebP, Photoshop : dimensions, appareil, date et lieu de prise de vue |
| Archives | ZIP, 7-Zip, RAR, CAB, TAR, GZIP, BZIP2, XZ, ISO, emboîtées jusqu'à quatre fois |
| Téléphones et messageries instantanées | SMS et MMS d'Android, Google Messages, iMessage, WhatsApp, Skype, Messenger, journaux d'appels, contacts, vCard ; sauvegardes `.ab` d'Android |
| Comptes et agendas | Google Takeout (activité, YouTube, Chrome, courriels, contacts), `.ics`, agenda d'Android |
| Navigateurs | Chrome et ses proches, Firefox, Safari |
| Windows | raccourcis, listes de raccourcis, corbeille (XP compris), Prefetch, index de recherche, pense-bêtes |
| Stockage en ligne | Google Drive (`snapshot.db`, `sync_log.log`) |

Un format reconnu sans être lu (OneNote, Access, Visio, son, vidéo…) est nommé, avec son empreinte.

## Ce que l'analyste doit savoir

- Le genre d'un fichier est reconnu à ses octets. Quand son nom en annonce un autre, le constat le
  dit : `extension_trompeuse` et `remarque`.
- Effacé peut vouloir dire quatre choses, que le constat distingue. `efface` : le fichier lui-même
  l'était sur le disque. `recupere` : le courriel ou la ligne a été retrouvé dans une zone libre de
  sa boîte ou de sa base. `cliche_du` : le fichier vient d'une ancienne copie gardée par Windows.
  Le type `corbeille` : le fichier a été jeté, à la date indiquée.
- Un élément récupéré peut être coupé, ou mêler deux éléments. Un élément absent ne prouve rien.
- L'expéditeur, la date et l'adresse d'un courriel, l'auteur et les dates d'un document sont écrits
  par des logiciels : ils se falsifient.
- L'adresse IP d'un courriel est celle notée par le premier relais. C'est souvent celle d'un serveur.
- Une photo donne l'heure de l'appareil, sans fuseau : `heure_locale`.
- `texte` garde le début du contenu (`texte_coupe` le dit) et sert à la recherche.
- Un raccourci ou une liste de raccourcis montre qu'un fichier a été ouvert, avec le nom et le
  numéro de série du support : de quoi retrouver une clé ou un CD. Il ne montre pas une copie.
- Prefetch prouve un lancement ; il garde les huit derniers depuis Windows 8, un seul avant.
- Les pièces jointes sont gardées sous leur empreinte dans `bruts/pieces-jointes.zip`, 4 Go au plus.
- Une archive ou un document protégé par un mot de passe n'est pas lu : le message le dit.
- Ne sont pas lus : les boîtes d'Outlook Express (`.dbx`) et de Lotus Notes, les sauvegardes
  chiffrées de téléphone, les bases WhatsApp chiffrées (`.crypt14`), les miniatures de Windows.
- L'activité d'un compte Google est écrite dans la langue du compte, avec un fuseau : une date au
  fuseau inconnu n'est pas gardée. Les positions (`Location History`) ne sont pas lues à part.
- Le texte d'une image n'est pas lu (pas de reconnaissance de caractères).

## Essais

`uv run pytest`, puis `tests/essai.sh` : le conteneur, sans réseau et avec les droits de la
plateforme, lit une archive fabriquée sur place.
