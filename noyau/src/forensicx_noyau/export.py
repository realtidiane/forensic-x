"""Archive d'une affaire : ce que FORENSIC-X sait, sans le contenu des preuves."""

import csv
import hashlib
import io
import json
import re
import zipfile
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

import psycopg
from psycopg.rows import dict_row

from . import liens
from .resultats import ResultatInvalide, lire_fichier

COLONNES_JOURNAL = (
    "sequence", "date_utc", "acteur", "action", "motif", "preuve_id", "details",
    "empreinte_precedente", "empreinte",
)  # fmt: skip
LISEZ_MOI = """Export de l'affaire {reference} : {intitule}
Créé le {date} (UTC) par FORENSIC-X.

affaire.json          Fiche de l'affaire : preuves, empreintes SHA-256, copies, membres
journal.csv, .json    Toutes les entrées du journal pour cette affaire
analyses.json         Outils, versions, états et empreintes des manifestes
liens.json            Liens proposés entre les preuves, avis des analystes et constats cités
analyses/             Pour chaque analyse, son manifeste et ses constats (.csv)
rapports/             Rapports validés, tels que leur empreinte est inscrite au journal
EMPREINTES.sha256     Empreinte de chaque fichier. À vérifier avec : sha256sum -c

Cette archive ne contient ni les preuves, ni les sorties brutes des outils. L'empreinte de
l'archive est inscrite au journal de l'affaire : elle prouve qu'une copie n'a pas été modifiée.
Le journal est commun à toutes les affaires. Les entrées des autres affaires manquent donc ici, et
seul le contrôle du registre peut vérifier toute la chaîne.

Dans les fichiers .csv, une apostrophe précède les textes qui commencent par = + - ou @. Elle
empêche un tableur d'exécuter une formule placée dans une preuve. Les heures sont en UTC.
"""


def _cellule(valeur: object) -> object:
    if valeur is None:
        return ""
    if isinstance(valeur, dict | list):
        return json.dumps(valeur, ensure_ascii=False)
    if isinstance(valeur, str) and valeur.lstrip()[:1] in ("=", "+", "-", "@"):
        return "'" + valeur
    return valeur


def _csv(colonnes: Iterable[str], lignes: Iterable[dict]) -> Iterator[str]:
    tampon = io.StringIO()
    ecrivain = csv.writer(tampon)
    # Le BOM fait reconnaître les accents par Excel.
    tampon.write("\ufeff")
    ecrivain.writerow([_cellule(c) for c in colonnes])
    for ligne in lignes:
        ecrivain.writerow([_cellule(ligne.get(c)) for c in colonnes])
        if tampon.tell() > 65536:
            yield tampon.getvalue()
            tampon.seek(0)
            tampon.truncate()
    yield tampon.getvalue()


def _json(contenu: object) -> list[str]:
    return [json.dumps(contenu, ensure_ascii=False, indent=2, default=str)]


def _constats(conn: psycopg.Connection, analyse: dict, type_: str) -> Iterator[str]:
    choix = (analyse["id"], type_)
    cles = [
        c
        for (c,) in conn.execute(
            "SELECT DISTINCT jsonb_object_keys(donnees) AS c FROM noyau.constat"
            " WHERE analyse_id = %s AND type = %s ORDER BY c",
            choix,
        )
    ]
    # Un curseur du serveur : un million de constats ne tient pas en mémoire.
    with conn.cursor("export", row_factory=dict_row) as curseur:
        curseur.itersize = 5000
        curseur.execute(
            "SELECT numero, date, type_date, sources, donnees FROM noyau.constat"
            " WHERE analyse_id = %s AND type = %s ORDER BY numero",
            choix,
        )
        lignes = (
            {f"donnee {k}": v for k, v in c["donnees"].items()}
            | {"numero": c["numero"], "date": c["date"] and c["date"].astimezone(UTC).isoformat(),
               "type_date": c["type_date"],
               "sources": " ".join(f"{s['fichier']}:{s['ligne']}" for s in c["sources"])}
            for c in curseur
        )  # fmt: skip
        colonnes = ["numero", "date", "type_date", *(f"donnee {c}" for c in cles), "sources"]
        yield from _csv(colonnes, lignes)


def nom_sur(texte: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", texte).strip("-.")[:60] or "sans-nom"


def nom_archive(affaire: dict) -> str:
    return f"{nom_sur(affaire['reference'])}-{datetime.now(UTC):%Y%m%d-%H%M}.zip"


def ecrire(
    cible: BinaryIO, conn: psycopg.Connection, analyses: Path, affaire: dict, journal: list[dict]
) -> str:
    """Écrit l'archive dans `cible` et rend son empreinte."""
    empreintes: list[str] = []
    noms = {p["id"]: p["nom"] for p in affaire["preuves"]}
    with zipfile.ZipFile(cible, "w", zipfile.ZIP_DEFLATED) as archive:
        ajouter = _ajouter(archive, empreintes)
        ajouter("LISEZ-MOI.txt", [LISEZ_MOI.format(
            reference=affaire["reference"], intitule=affaire["intitule"],
            date=f"{datetime.now(UTC):%Y-%m-%d %H:%M}",
        )])  # fmt: skip
        ajouter("affaire.json", _json(affaire))
        ajouter("journal.json", _json(journal))
        ajouter("journal.csv", _csv(COLONNES_JOURNAL, journal))
        with conn.transaction():
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            fiches = conn.cursor(row_factory=dict_row).execute(
                "SELECT id, preuve_id, copie_id, outil, version, motif, demandee_le, finie_le,"
                " etat, message, sha256, sha256_manifeste, constats FROM noyau.analyse"
                " WHERE affaire_id = %s ORDER BY demandee_le",
                (affaire["id"],),
            ).fetchall()  # fmt: skip
            ajouter("analyses.json", _json(fiches))
            trouves = liens.rapprocher(conn, affaire, journal)
            ajouter("liens.json", _json([x for x in trouves if x["propose"] or x["avis"]]))
            for numero, contenu in conn.execute(
                "SELECT numero, contenu FROM noyau.rapport WHERE affaire_id = %s ORDER BY numero",
                (affaire["id"],),
            ).fetchall():
                ajouter(f"rapports/rapport-{numero}.html", [contenu])
            for rang, a in enumerate(fiches, 1):
                nom = nom_sur(noms.get(str(a["preuve_id"]), ""))
                dossier = f"analyses/{rang:03}-{a['outil']}-{nom}"
                if a["sha256_manifeste"]:
                    ajouter(f"{dossier}/manifeste.json", [lire_manifeste_inscrit(analyses, a)])
                for type_ in sorted(a["constats"] or {}):
                    ajouter(f"{dossier}/{type_}.csv", _constats(conn, a, type_))
        archive.writestr("EMPREINTES.sha256", "\n".join(empreintes) + "\n")
    cible.seek(0)
    empreinte = hashlib.file_digest(cible, "sha256").hexdigest()
    cible.seek(0)
    return empreinte


def _ajouter(archive: zipfile.ZipFile, empreintes: list[str]) -> Callable:
    def ajouter(nom: str, morceaux: Iterable[str | bytes]) -> None:
        empreinte = hashlib.sha256()
        with archive.open(nom, "w", force_zip64=True) as f:
            for morceau in morceaux:
                octets = morceau.encode() if isinstance(morceau, str) else morceau
                empreinte.update(octets)
                f.write(octets)
        empreintes.append(f"{empreinte.hexdigest()}  {nom}")

    return ajouter


def lire_manifeste_inscrit(analyses: Path, a: dict) -> bytes:
    contenu = lire_fichier(analyses / a["outil"] / "resultats", str(a["id"]), "manifeste.json")
    if contenu is None or hashlib.sha256(contenu).hexdigest() != a["sha256_manifeste"]:
        raise ResultatInvalide(
            f"Le manifeste de l'analyse {a['id']} a disparu ou changé depuis son inscription au"
            " journal. Export refusé."
        )
    return contenu
