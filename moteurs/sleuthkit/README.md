# Moteur disque : The Sleuth Kit

Lance The Sleuth Kit 4.15.0 sur une image de disque et rend, au
[format commun](../../docs/format-analyses.md), ses partitions et ses fichiers, effacés compris.

## Ce qui se dépose

| Sorte | Formats |
| --- | --- |
| Image brute | `.dd`, `.img`, `.raw`, `.bin`, entière ou coupée (`.001`, `.002`…) |
| Image EnCase | `.E01`, seule ou en morceaux (`.E01`, `.E02`…) |
| CD, DVD, Blu-ray | ISO 9660 et UDF, disques gravés en plusieurs fois compris |
| Disque de machine virtuelle | VMDK (en un ou plusieurs fichiers), VHD, VHDX, VDI, QCOW2, DMG |

Tous les morceaux d'une image se déposent dans une seule archive ZIP, 7-Zip, RAR ou TAR. Une image
seule peut aussi être compressée (`.gz`, `.bz2`, `.xz`). Prévoir la taille du disque déplié en place
libre : l'archive et le disque virtuel sont convertis en image brute le temps de l'analyse. DMG n'a
pas été essayé sur un vrai fichier.

Systèmes de fichiers lus : NTFS, FAT, exFAT, ext2 à ext4, HFS+, UFS, ISO 9660, YAFFS2 (The Sleuth
Kit) et UDF (lecteur écrit pour la plateforme).

**Ne se lisent pas** : Ex01, L01, AD1, AFF, l'instantané d'une machine virtuelle sans son disque de
départ, un volume chiffré (BitLocker, LUKS), LVM ou APFS. Le message dit ce qui manque.

## Ce que l'analyste doit savoir

- Le moteur lit les noms, les tailles et les dates. Il ne garde le contenu que de six
  sortes de fichiers : les documents, courriels et traces d'ouverture (`bruts/documents.zip`, voir
  plus bas) et, s'ils ne sont pas effacés, les journaux Windows de
  `Windows/System32/winevt/Logs` (`bruts/journaux-windows.zip`), les journaux
  des accès des serveurs web (`bruts/journaux-web.zip`), les tâches planifiées et
  l'historique des navigateurs (`bruts/traces-windows.zip`), et le registre de Windows, dont seules
  les clés utiles sont transcrites (`bruts/registre.txt`). La même image rend toujours les mêmes sorties.
- Documents : `bruts/documents.zip` réunit les messageries, les documents, les photos, les bases de
  téléphone et les traces d'ouverture de Windows, effacés et anciennes versions compris. Le
  [moteur des documents](../documents/README.md) les lit. Sur un disque avec un système, les
  dossiers du système et des programmes sont laissés de côté ; sur une clé ou un CD, tout est pris.
  Au plus 20 000 fichiers et 12 Go, messageries d'abord : le message dit ce qui n'a pas tenu.
- Anciennes versions : Windows garde des clichés d'un volume (« versions précédentes »). Les fichiers
  de chaque cliché qui ont changé ou disparu depuis sont listés avec sa date (`cliche_du`). Un
  fichier effacé avec soin peut y être resté.
- CD et DVD gravés en plusieurs fois : un fichier « effacé » reste sur le disque. Chaque gravure est
  relue, et les fichiers disparus sont rendus comme effacés, avec leur contenu.
- Serveurs web : les journaux d'Apache, de nginx, de Tomcat et d'IIS sont reconnus à leur nom usuel
  (`access.log`, `W3SVC1/u_ex….log`, le dossier `log/nginx`…), sur tous les systèmes de fichiers. Un
  nom inhabituel n'est pas vu : il faut alors déposer ce journal à part.
- Programmes : l'empreinte SHA-256 des programmes et des scripts est calculée (`sha256`,
  `bruts/empreintes.txt`), sans les écrire ni les lancer. Ne sont pas lus : les fichiers effacés ou
  de plus de 100 Mo, les bibliothèques (`.dll`, `.sys`) du dossier Windows et ses réserves de mises
  à jour. Un programme malveillant sous une autre extension n'a donc pas d'empreinte. Un fichier
  compressé par Windows 10 ne rend que des zéros : il est compté à part, sans empreinte.
- Tâches planifiées : la commande, ses arguments, ses déclencheurs et son compte, d'après
  `Windows/System32/Tasks`. La date est celle du fichier. Une tâche connue du seul registre de
  Windows, sans fichier, n'apparaît pas.
- Historique web : Chrome, Edge, Brave, Vivaldi, Opera, Firefox, et la base commune d'Internet
  Explorer et de l'Explorateur (`WebCacheV01.dat`), qui note aussi des fichiers ouverts et des
  serveurs FTP. Une navigation privée ou un historique effacé n'y sont pas. Une visite ne dit pas
  qui était devant l'écran. Les lignes effacées à l'intérieur d'une base sont cherchées par le
  moteur des documents. Pour Internet Explorer, seule la dernière visite de chaque page est sûre.
- Registre de Windows : programmes lancés et installés, démarrages automatiques, services, comptes, clés
  USB, dossiers et fichiers ouverts, mots cherchés, partages réseau, saisies et réglages, d'après
  `SOFTWARE`, `SYSTEM`, `SAM`, `Amcache.hve`, le `NTUSER.DAT` et le `UsrClass.dat` de chaque compte. Les changements encore dans les journaux d'une ruche (`.LOG1`, `.LOG2`) y sont
  repris, sauf ceux du format d'avant Windows 8.1 : le message le dit alors.
- UserAssist et BAM prouvent un lancement. Amcache et ShimCache montrent qu'un programme a été vu par
  Windows, pas qu'il a été lancé. ShimCache n'est lu qu'à partir de Windows 8.1.
- Le registre d'un contrôleur de domaine ne contient pas les comptes du domaine. Les empreintes de
  mots de passe ne sont jamais recopiées, et les clés effacées ne sont pas cherchées.
- Un fichier effacé est visible tant que son entrée existe. Si l'entrée a resservi, sa taille et
  ses dates sont celles d'un autre fichier : le constat le dit.
- Le journal des changements de Windows (`$UsnJrnl`) donne le nom et l'heure des fichiers créés,
  renommés ou effacés, même disparus depuis. Windows n'en garde que la partie la plus récente :
  l'absence d'un fichier ne prouve rien. Le dossier est vide (`null`) s'il a disparu ou si son
  numéro a resservi ; sinon c'est son chemin actuel. S'il y a trop de changements, les noms rares
  restent entiers et les autres ne gardent que les plus récents : un message le dit. `bruts/` garde
  le journal d'origine (`.bin`) et toute sa transcription (`.txt`).
- Un vrai fichier dont le nom finit par « (deleted) » paraît effacé : The Sleuth Kit écrit les deux
  de la même façon.
- Un volume FAT ou exFAT garde l'heure de l'ordinateur sans son fuseau. Ses dates sont rendues
  telles qu'écrites, donc pas en UTC.
- Sous NTFS, un fichier a deux jeux de dates. Celles du nom (`nom_cree_le`, `nom_modifie_le`) se
  falsifient moins facilement que les autres : un écart mérite un regard.

## Extraire un fichier

`moteur_sleuthkit.fichier` sort de l'image un seul fichier, choisi dans la liste, d'un gigaoctet au
plus. Il est rangé dans une archive, jamais lancé. Une taille différente de celle de la liste rend
l'extraction « incomplète ». Un fichier effacé peut avoir perdu son contenu : l'empreinte ne prouve
que ce qui a été lu, pas ce que le fichier était.

## Essais

    uv run pytest
    tests/essai.sh        # avec Docker : compare à The Sleuth Kit lancé seul
