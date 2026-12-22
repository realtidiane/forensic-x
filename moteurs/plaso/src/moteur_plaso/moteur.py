"""Moteur de chronologie : lance Plaso et rend les événements datés au format commun."""

import json
import sys
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from importlib.metadata import version
from pathlib import Path

from .echange import Bilan, Echec, lancer, servir

ANALYSEURS = "winevtx,winevt"
SORTIE = "chronologie.jsonl"
CONSTATS_MAX = 1_000_000
TEXTE_MAX = 1_000
UNE_SECONDE = 1_000_000
EPOQUE = datetime(1970, 1, 1, tzinfo=UTC)
DATES = {
    "Content Modification Time": "ecriture",
    "Creation Time": "creation",
}


def _couper(texte: str) -> str:
    return texte if len(texte) <= TEXTE_MAX else texte[:TEXTE_MAX] + " (suite dans la sortie brute)"


def _resume(message: str) -> str:
    """Première phrase du message de Windows, quand Plaso connaît le modèle."""
    _, trouve, texte = message.partition(" Message string: ")
    return _couper(texte.split("\\r")[0].split("\\n")[0].strip()) if trouve else ""


def _journal(e: dict) -> str:
    chemin = e.get("pathspec") or {}
    lieu = str(chemin.get("location", ""))
    return lieu.lstrip("/") if chemin.get("type_indicator") != "OS" else Path(lieu).name


def _date(e: dict) -> str | None:
    """Une date nulle de Windows (1601) signifie que la date n'est pas renseignée."""
    if (e.get("date_time") or {}).get("timestamp") == 0:
        return None
    # Le calcul entier évite l'arrondi d'un nombre à virgule.
    return (EPOQUE + timedelta(microseconds=e["timestamp"])).isoformat()


@dataclass
class Conversion:
    """Convertit la sortie au fil de l'eau : elle peut dépasser la mémoire."""

    sortie: Path
    limite: int = CONSTATS_MAX

    def __iter__(self) -> Iterator[dict]:
        vus: dict[tuple, int] = {}
        rendus = 0
        with self.sortie.open(encoding="utf-8", errors="replace") as f:
            for numero, ligne in enumerate(f):
                e = json.loads(ligne)
                cle = (_journal(e), e.get("offset"), e.get("record_number"))
                # Windows date chaque événement deux fois. Un écart plus grand est gardé :
                # il peut révéler une horloge modifiée.
                if cle in vus and abs(e["timestamp"] - vus[cle]) < UNE_SECONDE:
                    continue
                vus[cle] = e["timestamp"]
                if rendus >= self.limite:
                    return
                rendus += 1
                yield self._constat(numero, e)

    def _constat(self, numero: int, e: dict) -> dict:
        etiquettes = (e.get("tag") or {}).get("labels") or []
        return {
            "type": "evenement", "date": _date(e),
            "type_date": DATES.get(e["timestamp_desc"], e["timestamp_desc"]),
            "sources": [{"fichier": f"bruts/{SORTIE}", "ligne": numero}],
            "donnees": {
                "source": e.get("source_name"), "evenement": e.get("event_identifier"),
                "enregistrement": e.get("record_number"), "ordinateur": e.get("hostname"),
                "utilisateur": e.get("user_sid"), "journal": _journal(e),
                "resume": _resume(e.get("message", "")),
                "valeurs": _couper("\n".join(str(v) for v in e.get("strings") or [] if v)),
                "recupere": "recovered" in etiquettes,
            },
        }  # fmt: skip


@dataclass(frozen=True)
class Plaso:
    programmes: Path = Path(sys.executable).parent
    limite: int = CONSTATS_MAX

    def analyser(self, copie: Path, bruts: Path) -> Bilan:
        travail = bruts.parent / "travail"
        travail.mkdir()
        communs = ["--unattended", "--logfile"]
        extraction = lancer(
            "log2timeline", self.programmes / "log2timeline",
            [*communs, "log2timeline.log.gz", "--status_view", "none", "--workers", "2",
             "--temporary_directory", str(travail), "--parsers", ANALYSEURS,
             "--storage-file", "chronologie.plaso", str(copie)],
            bruts,
        )  # fmt: skip
        self._verifier(extraction, "log2timeline")
        bilan = lancer(
            "pinfo", self.programmes / "pinfo",
            ["--output-format", "json", "chronologie.plaso"], bruts,
        )  # fmt: skip
        self._verifier(bilan, "pinfo")
        compteurs = json.loads((bruts / "pinfo.json").read_text(encoding="utf-8"))
        compteurs = compteurs.get("storage_counters") or {}
        evenements = (compteurs.get("parsers") or {}).get("total", 0)
        illisibles = Counter(compteurs.get("warnings_by_parser") or {}).total()
        if not evenements:
            raise Echec(
                "Aucun événement trouvé. Il faut un journal Windows .evtx, ou une archive .zip"
                " qui en contient, sans mot de passe."
            )
        tri = lancer(
            "psort", self.programmes / "python",
            ["-m", "moteur_plaso.psort", *communs, "psort.log.gz", "--status_view", "none",
             "--temporary_directory", str(travail), "--output-format", "json_line",
             "--write", SORTIE, "chronologie.plaso"],
            bruts,
        )  # fmt: skip
        self._verifier(tri, "psort")
        phrases = [f"{evenements} dates relevées par Plaso."]
        if illisibles:
            phrases.append(
                f"{illisibles} enregistrements illisibles : il peut manquer des événements."
            )
        if evenements > self.limite:
            phrases.append(f"La chronologie s'arrête au plus à {self.limite} événements.")
        return Bilan(
            "partielle" if illisibles or evenements > self.limite else "terminee",
            " ".join(phrases),
            Conversion(bruts / SORTIE, self.limite),
            {
                "outil": "Plaso", "version": version("plaso"), "moteur": version("moteur-plaso"),
                "commandes": [extraction, bilan, tri], "analyseurs": ANALYSEURS,
                "compteurs": compteurs,
            },
        )  # fmt: skip

    def _verifier(self, execution: dict, nom: str) -> None:
        if execution["code"] != 0:
            raise Echec(f"Plaso s'est arrêté ({nom}). Le détail est dans les sorties brutes.")


def principal() -> None:
    servir(Plaso().analyser)
