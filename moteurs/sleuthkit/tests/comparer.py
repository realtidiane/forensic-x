"""Compare les constats du moteur aux listes de The Sleuth Kit lancé seul sur la même image.

Usage : comparer.py DOSSIER_DU_RESULTAT DOSSIER_DES_LISTES
Le dossier des listes contient une sortie de fls par partition, nommée DEBUT.body.
"""

import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

resultat, direct = map(Path, sys.argv[1:])
voulu, obtenu = Counter(), Counter()


def secondes(date):
    return str(int(datetime.fromisoformat(date).timestamp())) if date else "0"


for liste in direct.glob("*.body"):
    for numero, ligne in enumerate(liste.read_text(errors="replace").splitlines()):
        _, chemin, entree, mode, uid, gid, taille, *dates = ligne.split("|")
        if mode[0] not in "vV":
            voulu[liste.stem, numero, chemin, entree, mode, uid, gid, taille, *dates] += 1

for texte in (resultat / "constats.jsonl").read_text().splitlines():
    constat = json.loads(texte)
    if constat["type"] != "fichier_disque":
        continue
    d = constat["donnees"]
    fin = " (deleted-realloc)" if d["entree_reutilisee"] else " (deleted)" if d["efface"] else ""
    *nom, fichier = [s for s in constat["sources"] if s["fichier"].endswith(".body")]
    # Un nom NTFS sans contenu forme un constat à lui seul.
    seul = " ($FILE_NAME)" if not nom and "-48-" in d["entree"] else ""
    partition = str(d["partition"])
    dates = [secondes(d[x]) for x in ("lu_le", "modifie_le", "change_le", "cree_le")]
    obtenu[
        partition, fichier["ligne"], d["chemin"] + seul + fin, d["entree"], d["droits"], d["uid"],
        d["gid"], str(d["octets"]), *dates,
    ] += 1  # fmt: skip
    # La ligne du nom, sous NTFS, est jointe au fichier : son chemin et ses deux dates comptent.
    for source in nom:
        rendu = (
            f"{d['chemin']} ($FILE_NAME){fin}",
            *map(secondes, (d["nom_modifie_le"], d["nom_cree_le"])),
        )
        for cle in [k for k in voulu if k[:2] == (partition, source["ligne"])]:
            obtenu[cle] += (cle[2], cle[9], cle[11]) == rendu

print(
    f"{voulu.total()} lignes de fls seul, {obtenu.total()} retrouvées,"
    f" {(voulu - obtenu).total()} manquantes, {(obtenu - voulu).total()} en trop"
)
sys.exit(0 if not voulu - obtenu and not obtenu - voulu and voulu else 1)
