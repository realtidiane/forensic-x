"""Compare les constats du moteur aux journaux de Zeek lancé seul sur la même capture.

Usage : comparer.py DOSSIER_DU_RESULTAT DOSSIER_DES_JOURNAUX_DE_ZEEK
"""

import json
import sys
from collections import Counter
from pathlib import Path

# Une valeur de chaque type de constat, et son nom chez Zeek.
REPERES = {
    "http": ("echange_web", "adresse", "uri"), "dns": ("nom_demande", "nom", "query"),
    "ssl": ("session_tls", "serveur", "server_name"),
    "x509": ("certificat", "empreinte", "fingerprint"), "files": ("fichier", "sha256", "sha256"),
    "conn": ("flux", "octets_recus", "resp_bytes"),
}  # fmt: skip
resultat, direct = map(Path, sys.argv[1:])


def lire(chemin):
    return [json.loads(x) for x in chemin.read_text().splitlines()]


voulu = Counter()
for chemin in direct.glob("*.log"):
    if chemin.stem != "packet_filter":
        genre, _, source = REPERES.get(chemin.stem, ("echange", None, "uid"))
        voulu.update(
            (genre, chemin.stem, x["ts"], x.get("uid"), x.get(source)) for x in lire(chemin)
        )
obtenu = Counter()
for constat in lire(resultat / "constats.jsonl"):
    if constat["type"] in ("machine", "adresse_externe"):
        continue  # Tirés de plusieurs lignes : voir test_synthese.py.
    journal = Path(constat["sources"][0]["fichier"]).stem
    nom = REPERES.get(journal, (None, "connexion", None))[1]
    d = constat["donnees"]
    obtenu[constat["type"], journal, constat["date"], d.get("connexion"), d[nom]] += 1

print(
    f"{voulu.total()} lignes de Zeek seul, {obtenu.total()} constats,"
    f" {(voulu - obtenu).total()} manquantes, {(obtenu - voulu).total()} en trop"
)
sys.exit(0 if voulu == obtenu and voulu else 1)
