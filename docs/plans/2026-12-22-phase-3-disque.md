# Phase 3, seconde partie : disques

**But** : lire une image de disque depuis l'interface, hors ligne, avec les mêmes listes que The
Sleuth Kit lancé seul, et sans modifier l'original.

## Lots

| Lot | Contenu | Preuve attendue |
| --- | --- | --- |
| 1 | Moteur The Sleuth Kit : partitions, fichiers, fichiers effacés, dates | Aucune ligne de `fls` manquante ou en trop, images inchangées |
| 2 | Alertes : résumé par gravité, filtres, regroupement par règle | Les totaux du résumé sont ceux de la liste |
| 3 | Interface : bouton, tableaux et chronologie des fichiers | Parcours complet dans la CI |

Le lot 2 vient du premier essai réel de l'interface : 14 054 alertes en une seule liste.

## Vérifié avant de coder

- The Sleuth Kit 4.15.0 est compilé depuis l'archive de son projet, fixée par son empreinte.
- Images d'essai : trois images publiques de *Digital Forensics Tool Testing*, 172 Mo au total : six
  partitions FAT16, fichiers effacés sous FAT et sous NTFS. La dernière est aussi mise en E01.
- Deux failles de lecture hors limites restent ouvertes dans la version 4.15.0 (CVE-2026-120453 et
  CVE-2026-120454). Elles peuvent arrêter une analyse ; le conteneur n'a ni réseau ni accès au coffre.

## Pas couvert

Volumes chiffrés, LVM, APFS, E01 en plusieurs morceaux. L'analyse le dit au lieu de se taire.
Une image de plusieurs centaines de gigaoctets n'a pas été essayée.
