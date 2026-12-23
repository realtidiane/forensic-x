"""État des moteurs et de la file, pour l'administrateur. Rien ici ne désigne une affaire."""

import os
import shutil
import time
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

OUTILS = (
    "volatility", "hayabusa", "plaso", "zeek", "suricata", "sleuthkit", "web", "programme",
    "extraction",
)  # fmt: skip
# Un moteur donne signe de vie toutes les deux secondes, sauf pendant une analyse.
DELAI_VIE = 30


def _silence(analyses: Path, outil: str) -> float | None:
    """Secondes depuis le dernier signe de vie. Le moteur est hostile : lstat ne suit aucun lien."""
    try:
        return max(0, time.time() - (analyses / outil / "resultats" / ".vivant").lstat().st_mtime)
    except OSError:
        return None


def etat(conn: psycopg.Connection, analyses: Path) -> dict:
    with conn.cursor(row_factory=dict_row) as curseur:
        lignes = curseur.execute(
            "SELECT outil, count(*) FILTER (WHERE etat = 'en_attente') AS en_attente,"
            " count(*) FILTER (WHERE etat = 'en_cours') AS en_cours,"
            " count(*) FILTER (WHERE etat IN ('terminee', 'partielle')) AS terminees,"
            " count(*) FILTER (WHERE etat = 'echouee') AS echouees,"
            " count(*) FILTER (WHERE etat = 'annulee') AS annulees,"
            " min(demandee_le) FILTER (WHERE finie_le IS NULL) AS plus_ancienne,"
            " max(finie_le) AS derniere_fin FROM noyau.analyse GROUP BY outil"
        ).fetchall()
    connus = {ligne.pop("outil"): ligne for ligne in lignes}
    vide = {
        "en_attente": 0, "en_cours": 0, "terminees": 0, "echouees": 0, "annulees": 0,
        "plus_ancienne": None, "derniere_fin": None,
    }  # fmt: skip
    moteurs = []
    for outil in OUTILS:
        nombres = connus.get(outil, vide)
        silence = _silence(analyses, outil)
        if nombres["en_cours"]:
            vie = "occupe"
        elif silence is not None and silence < DELAI_VIE:
            vie = "pret"
        else:
            vie = "muet"
        moteurs.append({"outil": outil, "vie": vie} | nombres)
    espace = shutil.disk_usage(analyses)
    return {
        "moteurs": moteurs,
        "disques": [{
            "nom": "Résultats des analyses", "disque": os.stat(analyses).st_dev,
            "total": espace.total, "libre": espace.free,
        }],
    }  # fmt: skip
