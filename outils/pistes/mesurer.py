"""Montre les pistes que les règles proposent, sur les affaires inventées ou sur un export.

    python3 mesurer.py inventees affaires.json
    python3 mesurer.py export DOSSIER

Crée une base provisoire sur le serveur de FORENSICX_TEST_BASE, puis l'efface."""

import gzip
import json
import os
import sys
import time
from collections import defaultdict
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg.conninfo import make_conninfo
from psycopg_pool import ConnectionPool

import forensicx_noyau
from forensicx_noyau import liens, pistes
from forensicx_noyau.rapport import cle, lire_constats
from forensicx_noyau.redaction import decrire


def charger_inventees(conn: psycopg.Connection, fichier: Path) -> dict[str, dict]:
    fiches = {}
    for nom, preuves in json.loads(fichier.read_text()).items():
        ids = {p: str(uuid4()) for p in preuves}
        fiches[nom] = fiche = {"id": str(uuid4()), "preuves": [
            {"id": i, "nom": p, "origine_id": ids["disque"] if p == "journaux" else None}
            for p, i in ids.items()
        ]}  # fmt: skip
        for p, (outil, *constats) in preuves.items():
            analyse = uuid4()
            _analyse(conn, analyse, fiche["id"], ids[p], outil, "terminee", "now")
            for n, (type_, date, type_date, donnees) in enumerate(constats, 1):
                conn.execute(
                    "INSERT INTO noyau.constat VALUES (%s,%s,%s,%s,%s,'[]',%s)",
                    (analyse, n, type_, date, type_date, json.dumps(donnees)),
                )
    return fiches


def _analyse(conn, id_, affaire, preuve, outil, etat, finie) -> None:
    conn.execute(
        "INSERT INTO noyau.analyse (id, affaire_id, preuve_id, copie_id, outil, fichier, sha256,"
        " motif, etat, finie_le, fin_inscrite_le) VALUES (%s,%s,%s,%s,%s,'f','s','m',%s,%s,now())",
        (id_, affaire, preuve, uuid4(), outil, etat, finie),
    )


def charger_export(conn: psycopg.Connection, dossier: Path) -> dict[str, dict]:
    def lire(nom: str) -> list[list[str]]:
        texte = (dossier / nom).read_bytes()
        texte = gzip.decompress(texte) if nom.endswith(".gz") else texte
        return [x.split("\t") for x in texte.decode().splitlines()]

    origines = dict(lire("origines.tsv"))
    preuves = defaultdict(list)
    for id_, affaire, nom in lire("preuves.tsv"):
        preuves[affaire].append({"id": id_, "nom": nom, "origine_id": origines.get(id_)})
    for id_, affaire, preuve, outil, etat, finie in lire("analyses.tsv.gz"):
        _analyse(conn, id_, affaire, preuve, outil, etat, finie)
    with conn.cursor().copy(
        "COPY noyau.constat (analyse_id, numero, type, date, type_date, sources, donnees)"
        " FROM STDIN"
    ) as copie:
        copie.write(gzip.decompress((dossier / "constats.tsv.gz").read_bytes()))
    return {ref: {"id": id_, "preuves": preuves[id_]} for id_, ref in lire("affaires.tsv")}


def montrer(conn: psycopg.Connection, nom: str, fiche: dict) -> None:
    communs = liens.rapprocher(conn, fiche, [])
    debut = time.monotonic()
    trouvees = pistes.proposer(conn, fiche, communs)
    duree = time.monotonic() - debut
    print(f"\n## {nom} : {len(trouvees)} piste(s), {duree:.2f} s")
    lus = lire_constats(conn, fiche, [c for p in trouvees for c in p["constats"]])
    noms = {p["id"]: p["nom"] for p in fiche["preuves"]}
    for p in trouvees:
        print(f"- [{p['code']}] {p['verifier']}\n  {p['raison']}")
        for c in (lus[cle(c)] for c in p["constats"]):
            print("    ·", decrire(c, noms[str(c["preuve_id"])]))


def main() -> None:
    serveur, nom = os.environ["FORENSICX_TEST_BASE"], f"pistes_{os.getpid()}"
    charger = {"inventees": charger_inventees, "export": charger_export}[sys.argv[1]]
    schema = Path(forensicx_noyau.__file__).with_name("schema.sql").read_text()
    with psycopg.connect(serveur, autocommit=True) as admin:
        admin.execute(f"CREATE DATABASE {nom}")
        try:
            with ConnectionPool(
                make_conninfo(serveur, dbname=nom), kwargs={"autocommit": True}, open=True
            ) as pool, pool.connection() as conn:  # fmt: skip
                conn.execute(schema)
                fiches = charger(conn, Path(sys.argv[2]))
                for (a,) in conn.execute("SELECT id FROM noyau.analyse").fetchall():
                    liens.relever_analyse(pool, a)
                conn.execute("ANALYZE")
                for affaire, fiche in fiches.items():
                    montrer(conn, affaire, fiche)
        finally:
            admin.execute(f"DROP DATABASE {nom} WITH (FORCE)")


if __name__ == "__main__":
    main()
