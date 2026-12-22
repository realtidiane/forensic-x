"""Compare les constats du moteur aux alertes de Suricata lancé seul sur la même capture.

Usage : comparer.py DOSSIER_DU_RESULTAT ALERTES_DIRECTES.jsonl [MINIMUM]
"""

import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

resultat, direct = map(Path, sys.argv[1:3])
minimum = int(sys.argv[3]) if len(sys.argv) > 3 else 0


def lire(chemin):
    return [json.loads(x) for x in chemin.read_text().splitlines()]


voulu = Counter(
    (datetime.fromisoformat(a["timestamp"]), a["pcap_cnt"], a["alert"]["signature"],
     f"{a['alert']['gid']}:{a['alert']['signature_id']}:{a['alert']['rev']}")
    for a in lire(direct)
)  # fmt: skip
obtenu = Counter(
    (datetime.fromisoformat(c["date"]), c["donnees"]["paquet"], c["donnees"]["regle"],
     c["donnees"]["id_regle"])
    for c in lire(resultat / "constats.jsonl")
)  # fmt: skip
for (_, _, regle, _), nombre in obtenu.most_common(5):
    print(f"  {nombre} × {regle}")
print(
    f"{voulu.total()} alertes de Suricata seul, {obtenu.total()} constats,"
    f" {(voulu - obtenu).total()} manquantes, {(obtenu - voulu).total()} en trop"
)
sys.exit(0 if voulu == obtenu and voulu.total() >= minimum else 1)
