"""Échange avec les moteurs. Chaque passage reprend là où un arrêt a pu l'interrompre."""

import json
import logging
import os
import threading
import time
from collections import Counter
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from . import elements, liens, resultats
from .registre import Refus, Registre
from .resultats import ResultatInvalide

# Un moteur regarde ses demandes toutes les deux secondes.
DELAI_PRISE = 60
SANS_REPONSE = (
    "Le moteur n'a pas encore pris la demande : il se prépare ou il est arrêté. Elle reste en"
    " attente et les autres analyses passent devant. Si cela dure, prévenez l'administrateur."
)
# Un moteur en marche s'arrête en une seconde ou deux. Au-delà, il est arrêté lui-même.
DELAI_ANNULATION = 30
FINAUX = ("terminee", "partielle", "echouee", "annulee")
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
            for a in curseur.execute(
                "SELECT *, now() - annulee_le > make_interval(secs => %s) AS delai_passe"
                " FROM noyau.analyse WHERE finie_le IS NULL AND annulee_le IS NOT NULL",
                (DELAI_ANNULATION,),
            ).fetchall():
                self._annuler(conn, a)
            # Une seule analyse à la fois, tous moteurs confondus : la mémoire du serveur l'impose.
            a = curseur.execute(
                "SELECT * FROM noyau.analyse WHERE finie_le IS NULL"
                " ORDER BY annulee_le IS NULL, coalesce(reportee_le, demandee_le), id LIMIT 1"
            ).fetchone()
            # Une annulation en cours occupe encore son moteur.
            if a and not a["annulee_le"]:
                self._suivre(conn, a)
            for a in curseur.execute(
                "SELECT * FROM noyau.analyse WHERE finie_le IS NOT NULL AND fin_inscrite_le IS NULL"
            ).fetchall():
                self._inscrire(conn, a)
            # Après une mise à jour, les analyses déjà faites sont relues, une à chaque passage.
            a = curseur.execute(
                "SELECT id FROM noyau.analyse WHERE etat IN ('terminee', 'partielle')"
                " AND elements_version <> %s ORDER BY finie_le DESC LIMIT 1",
                (elements.VERSION,),
            ).fetchone()
        if a:
            liens.relever_analyse(self._pool, a["id"])

    def _annuler(self, conn: psycopg.Connection, a: dict) -> None:
        """Arrête le moteur s'il travaille. Un résultat arrivé entre-temps n'est pas importé."""
        racine = self._analyses / a["outil"]
        demande = racine / "demandes" / f"{a['id']}.json"
        signal = demande.with_suffix(".annulation")
        if demande.exists():
            signal.touch()
            demande.unlink()
        try:
            etat = resultats.lire_etat(racine / "resultats", str(a["id"]))
        except ResultatInvalide:
            etat = None
        fini = etat is not None and etat.etat in FINAUX
        if etat is None or fini or a["delai_passe"]:
            self._finir(conn, a, "annulee", "", "", None)
        if fini:
            signal.unlink(missing_ok=True)

    def _suivre(self, conn: psycopg.Connection, a: dict) -> None:
        racine = self._analyses / a["outil"]
        try:
            etat = resultats.lire_etat(racine / "resultats", str(a["id"]))
            if etat is None:
                self._transmettre(conn, racine / "demandes", a)
            elif etat.etat in FINAUX:
                self._importer(conn, a, etat)
            elif a["etat"] != etat.etat:
                conn.execute(
                    "UPDATE noyau.analyse SET etat = %s, message = %s WHERE id = %s",
                    (etat.etat, etat.message, a["id"]),
                )
        except ResultatInvalide as e:
            journal_technique.error("Analyse %s refusée : %s", a["id"], e)
            message = f"Le résultat du moteur a été refusé : {e}"
            self._finir(conn, a, "echouee", message, "", None)

    def _transmettre(self, conn: psycopg.Connection, dossier: Path, a: dict) -> None:
        demande = dossier / f"{a['id']}.json"
        if demande.exists():
            if time.time() - demande.stat().st_mtime > DELAI_PRISE:
                # Retirée avant de laisser passer les autres : deux moteurs ne doivent pas
                # travailler en même temps.
                demande.unlink()
                conn.execute(
                    "UPDATE noyau.analyse SET reportee_le = now(), message = %s WHERE id = %s",
                    (SANS_REPONSE, a["id"]),
                )
            return
        partiel = demande.with_suffix(".partiel")
        with partiel.open("w", encoding="utf-8") as f:
            contenu = {"version": 1, "fichier": a["fichier"], "sha256": a["sha256"]}
            if a["precisions"]:
                contenu["precisions"] = a["precisions"]
            json.dump(contenu, f)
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
        gravites: Counter = Counter()
        with conn.transaction():
            with conn.cursor().copy(
                "COPY noyau.constat (analyse_id, numero, type, date, type_date, sources, donnees)"
                " FROM STDIN"
            ) as copie:
                for numero, c in enumerate(resultats.lire_constats(racine, nom, manifeste), 1):
                    nombres[c.type] += 1
                    if c.type == "alerte" and c.donnees.get("gravite"):
                        gravites[str(c.donnees["gravite"])] += 1
                    copie.write_row((
                        a["id"], numero, c.type, c.date, c.type_date,
                        Jsonb([s.model_dump() for s in c.sources]), Jsonb(c.donnees),
                    ))  # fmt: skip
            if nombres:
                conn.execute(
                    "UPDATE noyau.analyse SET constats = %s, gravites = %s WHERE id = %s",
                    (Jsonb(nombres), Jsonb(gravites) if gravites else None, a["id"]),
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
