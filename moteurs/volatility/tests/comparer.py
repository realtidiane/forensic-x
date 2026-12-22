"""Compare les constats du moteur à des sorties de Volatility obtenues sans lui.

Usage : comparer.py DOSSIER_DU_RESULTAT DOSSIER_DES_SORTIES_DIRECTES
"""

import json
import sys
from collections import Counter
from pathlib import Path

resultat, direct = map(Path, sys.argv[1:])
constats = [json.loads(x) for x in (resultat / "constats.jsonl").read_text().splitlines()]
par_type = {t: [c for c in constats if c["type"] == t] for t in ("processus", "connexion")}


def lire(commande):
    return json.loads((direct / f"{commande}.json").read_text())


def processus_directs(commande):
    # Une capture peut contenir deux fois la même page : le moteur réunit les lignes identiques.
    return Counter(
        {
            (p["PID"], p["PPID"], p["ImageFileName"], p["CreateTime"], p["ExitTime"])
            for p in lire(commande)
        }
    )


def processus_constates(fichier):
    return Counter(
        (d["pid"], d["pid_parent"], d["nom"], c["date"], d["fin"])
        for c in par_type["processus"]
        for d in [c["donnees"]]
        if any(s["fichier"] == f"bruts/{fichier}.json" for s in c["sources"])
    )


attendus = {
    "windows.pslist": (processus_directs("windows.pslist"), processus_constates("windows.pslist")),
    "windows.psscan": (processus_directs("windows.psscan"), processus_constates("windows.psscan")),
    "windows.cmdline": (
        Counter((c["PID"], c["Args"]) for c in lire("windows.cmdline")),
        Counter(
            (d["pid"], d["ligne_de_commande"])
            for c in par_type["processus"]
            for d in [c["donnees"]]
            if d["dans_la_liste_active"]
        ),
    ),
    "windows.netscan": (
        Counter({
            (c["Proto"], c["LocalAddr"], c["LocalPort"], c["ForeignAddr"], c["ForeignPort"],
             c["State"], c["PID"], c["Owner"], c["Created"])
            for c in lire("windows.netscan")
        }),
        Counter(
            (d["protocole"], d["adresse_locale"], d["port_local"], d["adresse_distante"],
             d["port_distant"], d["etat"], d["pid"], d["processus"], c["date"])
            for c in par_type["connexion"]
            for d in [c["donnees"]]
        ),
    ),
}  # fmt: skip
ecarts = 0
for commande, (voulu, obtenu) in attendus.items():
    identique = voulu == obtenu and voulu.total() > 0
    ecarts += not identique
    print(f"{commande} : {voulu.total()} lignes, {'identiques' if identique else 'DIFFÉRENTES'}")
sys.exit(1 if ecarts else 0)
