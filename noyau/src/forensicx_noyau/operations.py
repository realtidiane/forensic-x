"""Quand chaque moteur a travaillé, et s'il répond. Pour le tableau de bord."""

from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import psycopg
from psycopg.rows import dict_row
from pydantic import AwareDatetime, BaseModel

from . import administration, resultats

JOURS = 3
OPERATIONS_MAX = 300
# Les dernières durées de chaque moteur, pour dire combien de temps il prend d'habitude.
DUREES_MAX = 15


class Periode(BaseModel):
    debut: AwareDatetime
    fin: AwareDatetime


def _periode(racine: Path, a: dict) -> tuple[datetime | None, datetime | None]:
    """Le moteur écrit ces dates lui-même : elles ne sortent pas de celles que le noyau connaît."""
    nom = str(a["id"])
    if a["etat"] == "en_cours":
        try:
            debut = (racine / nom / "etat.json").lstat().st_mtime
        except OSError:
            return None, None
        return max(datetime.fromtimestamp(debut, UTC), a["demandee_le"]), None
    try:
        contenu = resultats.lire_fichier(racine, nom, "manifeste.json")
        lue = resultats.lire(Periode, contenu) if contenu else None
    except (resultats.ResultatInvalide, OSError):
        lue = None
    if lue is None or not a["demandee_le"] <= lue.debut <= lue.fin <= a["finie_le"]:
        return None, a["finie_le"]
    return lue.debut, lue.fin


def lister(conn: psycopg.Connection, analyses: Path, affaires: list[UUID]) -> dict:
    curseur = conn.cursor(row_factory=dict_row)
    lignes = curseur.execute(
        "SELECT id, affaire_id, preuve_id, outil, etat, demandee_le, finie_le FROM ("
        "   SELECT *, row_number() OVER (PARTITION BY outil, etat IN ('terminee', 'partielle')"
        "     ORDER BY demandee_le DESC) AS rang FROM noyau.analyse"
        "   WHERE affaire_id = ANY(%s) AND etat <> 'annulee') t"
        " WHERE finie_le IS NULL OR finie_le > now() - make_interval(days => %s)"
        "   OR (rang <= %s AND etat IN ('terminee', 'partielle'))"
        " ORDER BY demandee_le DESC LIMIT %s",
        (affaires, JOURS, DUREES_MAX, OPERATIONS_MAX),
    ).fetchall()
    # Un moteur sert toutes les affaires : son état ne dit pas laquelle l'occupe.
    occupes = {
        outil
        for (outil,) in conn.execute(
            "SELECT DISTINCT outil FROM noyau.analyse WHERE etat = 'en_cours'"
        ).fetchall()
    }
    operations = []
    for a in lignes:
        debut, fin = _periode(analyses / a["outil"] / "resultats", a)
        operations.append(a | {"debut": debut, "fin": fin})
    return {
        "maintenant": datetime.now(UTC),
        "jours": JOURS,
        "moteurs": [
            {"outil": outil, "vie": administration.vie(analyses, outil, outil in occupes)}
            for outil in administration.OUTILS
        ],
        "operations": operations,
    }
