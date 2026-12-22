"""Compare les constats du moteur à la chronologie de Plaso lancé seul sur les mêmes journaux.

Usage : comparer.py DOSSIER_DU_RESULTAT SORTIE_DIRECTE.csv

La sortie directe vient du module « dynamic », sans message : le défaut évité par psort.py n'y joue
pas. Le moteur ne garde qu'une des deux dates d'un événement si elles sont à moins d'une seconde :
chaque date directe doit donc avoir un constat du même événement à moins d'une seconde.
"""

import csv
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

resultat, direct = map(Path, sys.argv[1:])
VIDE = datetime.fromisoformat("1601-01-01T00:00:00+00:00")


def lire_date(texte):
    if texte is None or texte in ("0000-00-00T00:00:00.000000+00:00", "Not set"):
        return VIDE
    return datetime.fromisoformat(texte)


obtenus = defaultdict(list)
total = 0
ajoutes = set()
for ligne in (resultat / "constats.jsonl").open():
    c = json.loads(ligne)
    d = c["donnees"]
    # Lus à part parce que Plaso les écarte : absents, par définition, de la sortie directe.
    if d.get("lecture") == "hors Plaso":
        ajoutes.add(c["sources"][0]["ligne"])
        continue
    # Le format CSV de Plaso remplace les virgules par des espaces.
    obtenus[d["journal"].replace(",", " "), str(d["enregistrement"])].append(lire_date(c["date"]))
    total += 1

attendus = manquants = 0
cles = set()
with direct.open(newline="") as f:
    for e in csv.DictReader(f):
        attendus += 1
        cle = e["display_name"].removeprefix("ZIP:/"), e["record_number"]
        cles.add(cle)
        date = lire_date(e["datetime"])
        if not any(abs((date - o).total_seconds()) < 1 for o in obtenus.get(cle, ())):
            manquants += 1
            if manquants <= 5:
                print("Manquant :", cle, e["datetime"], obtenus.get(cle))
en_trop = obtenus.keys() - cles
print(f"{attendus} dates de Plaso seul, {total} constats, {manquants} manquantes,", end=" ")
print(f"{len(en_trop)} événements en trop")
ecartes = json.loads((resultat / "manifeste.json").read_text())["compteurs"]["warnings_by_parser"]
print(f"{sum(ecartes.values())} enregistrements écartés par Plaso, {len(ajoutes)} lus à part")
complet = len(ajoutes) == sum(ecartes.values())
sys.exit(0 if complet and attendus and not manquants and not en_trop else 1)
