"""Compare les constats du moteur à un calcul séparé, écrit sans son code."""

import json
import sys
from collections import Counter
from pathlib import Path

resultat, journal = map(Path, sys.argv[1:])
constats = [json.loads(x) for x in (resultat / "constats.jsonl").open(encoding="utf-8")]
lignes = journal.read_text(encoding="utf-8", errors="replace").split("\n")[:-1]
attendus = Counter(x.split(" ", 1)[0] for x in lignes)
statuts = Counter(x.split('" ')[1].split(" ")[0] for x in lignes if '\\"' not in x)

visiteurs = {
    c["donnees"]["adresse"]: c["donnees"]["requetes"]
    for c in constats if c["type"] == "visiteur_web"
}  # fmt: skip
requetes = [c for c in constats if c["type"] == "requete_web"]
assert visiteurs == attendus, "Les visiteurs diffèrent."
assert len(requetes) == len(lignes), (len(requetes), len(lignes))
lus = Counter(
    str(c["donnees"]["statut"]) for c in requetes
    if '\\"' not in lignes[c["donnees"]["ligne"] - 1]
)  # fmt: skip
assert lus == statuts, (lus, statuts)
brut = (resultat / "bruts" / "requetes.txt").read_text(encoding="utf-8").split("\n")
for c in requetes:
    assert brut[c["sources"][0]["ligne"]] == lignes[c["donnees"]["ligne"] - 1]
print(f"{len(requetes)} requêtes et {len(visiteurs)} visiteurs identiques au calcul séparé.")
