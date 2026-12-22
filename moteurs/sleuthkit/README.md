# Moteur disque : The Sleuth Kit

Lance The Sleuth Kit 4.15.0 sur une image de disque et rend, au
[format commun](../../docs/format-analyses.md), ses partitions et ses fichiers, effacés compris.

**Entrée** : une image brute (`.dd`, `.img`, `.raw`) une image E01, ou une archive
`.zip` avec tous les morceaux d'une image E01 (`.E01`, `.E02`…). L'archive est dépliée le temps de
l'analyse : prévoir sa taille en place libre.

## Ce que l'analyste doit savoir

- Le moteur lit les noms, les tailles et les dates. Il ne sort du disque que trois sortes de
  fichiers, s'ils ne sont pas effacés : les journaux Windows de `Windows/System32/winevt/Logs`
  (`bruts/journaux-windows.zip`), les tâches planifiées et l'historique des navigateurs
  (`bruts/traces-windows.zip`). La même image rend toujours les mêmes archives.
- Tâches planifiées : la commande, ses arguments, ses déclencheurs et son compte, d'après
  `Windows/System32/Tasks`. La date est celle du fichier. Une tâche connue du seul registre de
  Windows, sans fichier, n'apparaît pas.
- Historique web : Chrome, Edge, Brave, Vivaldi, Opera, Firefox, et la base commune d'Internet
  Explorer et de l'Explorateur (`WebCacheV01.dat`), qui note aussi des fichiers ouverts et des
  serveurs FTP. Une navigation privée ou un historique effacé n'y sont pas. Une visite ne dit pas
  qui était devant l'écran. Les restes de lignes effacées à l'intérieur d'une base ne sont pas
  cherchés : `bruts/traces-windows.zip` permet de les fouiller avec un outil spécialisé. Pour Internet Explorer, seule la dernière visite de chaque page est sûre.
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
- Un volume chiffré (BitLocker, LUKS), LVM ou APFS n'est pas lu, et l'analyse est « incomplète ».
- Les disques virtuels VMDK et VHD ne sont pas pris : un VMDK peut désigner d'autres fichiers à
  ouvrir, donc la copie d'une autre affaire.

## Essais

    uv run pytest
    tests/essai.sh        # avec Docker : compare à The Sleuth Kit lancé seul
