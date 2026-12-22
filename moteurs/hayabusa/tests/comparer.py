"""Compare les constats du moteur aux alertes d'Hayabusa lancé seul sur les mêmes journaux.

Usage : comparer.py DOSSIER_DU_RESULTAT SORTIE_DIRECTE.jsonl
"""

import json
import sys
from collections import Counter
from pathlib import Path

resultat, direct = map(Path, sys.argv[1:])


def lire(chemin):
    return [json.loads(x) for x in chemin.read_text().splitlines() if x.strip()]


def cle(niveau, regle, ordinateur, canal, evenement, enregistrement, date):
    return niveau, regle, ordinateur, canal, evenement, enregistrement, date


voulu = Counter(
    cle(a["Level"], a.get("RuleID"), a.get("Computer"), a.get("Channel"), a.get("EventID"),
        a.get("RecordID"),
        a.get("Timestamp"))
    for a in lire(direct)
    if a["Level"] != "informational"
)  # fmt: skip
obtenu = Counter(
    cle(d["gravite"], d["id_regle"], d["ordinateur"], d["canal"], d["evenement"],
        d["enregistrement"], c["date"])
    for c in lire(resultat / "constats.jsonl")
    for d in [c["donnees"]]
)  # fmt: skip
identique = voulu == obtenu and voulu.total() > 0
print(f"{voulu.total()} alertes attendues, {obtenu.total()} obtenues :", identique)
sys.exit(0 if identique else 1)
