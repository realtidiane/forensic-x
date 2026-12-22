"""Échange avec les moteurs. Chaque passage reprend là où un arrêt a pu l'interrompre."""

import json
import logging
import os
import threading
from collections import Counter
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from . import resultats
from .registre import Refus, Registre
from .resultats import ResultatInvalide

FINAUX = ("terminee", "partielle", "echouee")
journal_technique = logging.getLogger("forensicx.noyau")


class Suivi:
    def __init__(self, pool: ConnectionPool, registre: Registre, analyses: Path):
        self._pool = pool
        self._registre = registre
        self._analyses = analyses

    def tourner(self, arret: threading.Event, intervalle: float = 2) -> None:
        while not arret.wait(intervalle):
            try:
                self.avancer()
            except Exception:
                journal_technique.exception("Suivi des analyses interrompu, nouvel essai bientôt")

    def avancer(self) -> None:
        with self._pool.connection() as conn, conn.cursor(row_factory=dict_row) as curseur:
            # Une seule analyse à la fois, tous moteurs confondus : la mémoire du serveur l'impose.
            a = curseur.execute(
                "SELECT * FROM noyau.analyse WHERE finie_le IS NULL"
                " ORDER BY demandee_le, id LIMIT 1"
            ).fetchone()
            if a:
                self._suivre(conn, a)
            for a in curseur.execute(
                "SELECT * FROM noyau.analyse WHERE finie_le IS NOT NULL AND fin_inscrite_le IS NULL"
            ).fetchall():
                self._inscrire(conn, a)

    def _suivre(self, conn: psycopg.Connection, a: dict) -> None:
        racine = self._analyses / a["outil"]
        try:
            etat = resultats.lire_etat(racine / "resultats", str(a["id"]))
            if etat is None:
                self._transmettre(racine / "demandes", a)
            elif etat.etat in FINAUX:
                self._importer(conn, a, etat)
            elif a["etat"] != etat.etat:
                conn.execute(
                    "UPDATE noyau.analyse SET etat = %s WHERE id = %s", (etat.etat, a["id"])
                )
        except ResultatInvalide as e:
            journal_technique.error("Analyse %s refusée : %s", a["id"], e)
            message = f"Le résultat du moteur a été refusé : {e}"
            self._finir(conn, a, "echouee", message, "", None)

    def _transmettre(self, dossier: Path, a: dict) -> None:
        demande = dossier / f"{a['id']}.json"
        if demande.exists():
            return
        partiel = demande.with_suffix(".partiel")
        with partiel.open("w", encoding="utf-8") as f:
            json.dump({"version": 1, "fichier": a["fichier"], "sha256": a["sha256"]}, f)
            f.flush()
            os.fsync(f.fileno())
        partiel.rename(demande)

    def _importer(self, conn: psycopg.Connection, a: dict, etat: resultats.Etat) -> None:
        racine, nom = self._analyses / a["outil"] / "resultats", str(a["id"])
        lu = resultats.lire_manifeste(racine, nom)
        if lu is None:
            if etat.etat != "echouee":
                raise ResultatInvalide("Le manifeste est absent.")
            self._finir(conn, a, etat.etat, etat.message, "", None)
            return
        manifeste, sha256 = lu
        if manifeste.sha256_entree != a["sha256"]:
            raise ResultatInvalide("Le manifeste concerne un autre fichier.")
        nombres: Counter = Counter()
        with conn.transaction():
            with conn.cursor().copy(
                "COPY noyau.constat (analyse_id, numero, type, date, type_date, sources, donnees)"
                " FROM STDIN"
            ) as copie:
                for numero, c in enumerate(resultats.lire_constats(racine, nom, manifeste), 1):
                    nombres[c.type] += 1
                    copie.write_row((
                        a["id"], numero, c.type, c.date, c.type_date,
                        Jsonb([s.model_dump() for s in c.sources]), Jsonb(c.donnees),
                    ))  # fmt: skip
            if nombres:
                conn.execute(
                    "UPDATE noyau.analyse SET constats = %s WHERE id = %s",
                    (Jsonb(nombres), a["id"]),
                )
            self._finir(conn, a, etat.etat, etat.message, manifeste.version, sha256)

    def _finir(self, conn, a: dict, etat: str, message: str, version: str, sha256) -> None:
        conn.execute(
            "UPDATE noyau.analyse SET etat = %s, message = %s, version = %s, sha256_manifeste = %s,"
            " finie_le = now() WHERE id = %s",
            (etat, message, version, sha256, a["id"]),
        )
        (self._analyses / a["outil"] / "demandes" / f"{a['id']}.json").unlink(missing_ok=True)

    def _inscrire(self, conn: psycopg.Connection, a: dict) -> None:
        try:
            self._registre.conclure(a["id"], a["etat"], a["version"], a["sha256_manifeste"])
        except Refus as e:
            journal_technique.warning("Fin de l'analyse %s pas encore inscrite : %s", a["id"], e)
            return
        conn.execute("UPDATE noyau.analyse SET fin_inscrite_le = now() WHERE id = %s", (a["id"],))
