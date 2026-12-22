# Moteur de chronologie : Plaso

Lance Plaso sur des journaux Windows et rend chaque événement daté au
[format commun](../../docs/format-analyses.md). Les résultats alimentent l'onglet « Chronologie ».

**Entrée** : un journal `.evtx`, ou une archive `.zip` qui en contient.

## Ce que l'analyste doit savoir

- Windows date chaque événement deux fois, à sa création et à son écriture. Quand les deux dates
  sont à moins d'une seconde, la chronologie n'en garde qu'une. Un écart plus grand est montré : il
  peut révéler une horloge modifiée, ou un poste lent.
- « Récupéré » signifie que l'événement vient d'une zone libérée du journal.
- Plaso écarte un enregistrement dont le numéro ou le niveau est écrit en texte : 1 678 sur les
  599 journaux d'essai, tous intacts. Le moteur les lit à part et les marque « hors Plaso ».
- Des enregistrements qui restent illisibles rendent l'analyse « incomplète ».
- Tout reste dans `bruts/`, y compris `chronologie.plaso`, que Timesketch sait lire.

## Deux défauts de Plaso contournés

- `acstore` 20261220 empêche Plaso 20261027 de fonctionner : la version précédente est figée.
- Un événement contenant `%%-1` arrête `psort` au milieu de la chronologie. `psort.py` l'évite.
- Plaso relit toute sa base pour chaque message qu'il ne trouve pas. `psort.py` retient ces absences :
  172 000 dates demandent 1 min 30 au lieu de 6.

## Essais

    uv run pytest
    tests/essai.sh        # avec Docker : compare à Plaso lancé seul
