"""Moteur de chronologie : lance Plaso et rend les événements datés au format commun."""

import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from importlib.metadata import version
from itertools import chain, islice
from pathlib import Path

from .echange import Bilan, Echec, lancer, servir
from .journaux import douteux, rendre_visible

ANALYSEURS = "winevtx,winevt"
SORTIE = "chronologie.jsonl"
COMPLEMENTS = "complements.jsonl"
HORS_PLASO = "hors Plaso"
ESPACE = "{http://schemas.microsoft.com/win/2004/08/events/event}"
CONSTATS_MAX = 1_000_000
TEXTE_MAX = 1_000
UNE_SECONDE = 1_000_000
CREATION = "Creation Time"
# Deux copies d'un enregistrement ont tout cela en commun.
IDENTITE = (
    "offset", "record_number", "hostname", "event_identifier", "source_name", "user_sid",
    "strings",
)  # fmt: skip
EPOQUE = datetime(1970, 1, 1, tzinfo=UTC)
DATES = {
    "Content Modification Time": "ecriture",
    CREATION: "creation",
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


def _recupere(e: dict) -> bool:
    return "recovered" in ((e.get("tag") or {}).get("labels") or [])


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
        return islice(self._reunis(), self.limite)

    def _reunis(self) -> Iterator[dict]:
        """Réunit les copies d'un événement, sans dépendre de leur ordre, qui varie chez Plaso."""
        groupes: dict[str, list[tuple[int, dict]]] = {}
        with self.sortie.open(encoding="utf-8", errors="replace") as f:
            for numero, ligne in enumerate(f):
                e = json.loads(ligne)
                cle = json.dumps([_journal(e), *(e.get(champ) for champ in IDENTITE)])
                # Windows date chaque événement deux fois. Un écart plus grand est gardé :
                # il peut révéler une horloge modifiée.
                limite = e["timestamp"] - UNE_SECONDE
                # Les groupes sont rangés par date : les premiers sont les plus anciens.
                if groupes and next(iter(groupes.values()))[0][1]["timestamp"] <= limite:
                    finis = [c for c, g in groupes.items() if g[0][1]["timestamp"] <= limite]
                    yield from self._rendre({c: groupes.pop(c) for c in finis})
                groupes.setdefault(cle, []).append((numero, e))
        yield from self._rendre(groupes)

    def _rendre(self, groupes: dict[str, list[tuple[int, dict]]]) -> Iterator[dict]:
        for _, copies in sorted(groupes.items(), key=lambda g: (g[1][0][1]["timestamp"], g[0])):
            numero, e = min(
                copies, key=lambda c: (c[1]["timestamp"], c[1]["timestamp_desc"] != CREATION)
            )
            # Récupéré seulement si aucune copie n'est encore en place dans le journal.
            yield self._constat(numero, e, all(_recupere(c) for _, c in copies))

    def _constat(self, numero: int, e: dict, recupere: bool) -> dict:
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
                "recupere": recupere,
            },
        }  # fmt: skip


def _nombre(texte: str | None) -> int | None:
    return int(texte) if texte and re.fullmatch(r"\d{1,18}", texte) else None


def _nommer(journaux: list[str]) -> str:
    suite = f" et {len(journaux) - 3} autres" if len(journaux) > 3 else ""
    return ", ".join(n[-150:] for n in journaux[:3]) + suite


def _dates(cree: str | None, ecrit: str | None) -> list[tuple[str | None, str | None]]:
    """Les deux dates de Windows, ou une seule si elles sont à moins d'une seconde."""
    dates = []
    for genre, texte in (("creation", cree), ("ecriture", ecrit)):
        try:
            # Windows écrit sept décimales, Python en lit six.
            lue = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", texte or ""))
        except ValueError:
            continue
        lue = lue if lue.tzinfo else lue.replace(tzinfo=UTC)
        if lue.year > 1601 and all(abs(lue - d) >= timedelta(seconds=1) for d, _ in dates):
            dates.append((lue, genre))
    return [(d.isoformat(), genre) for d, genre in dates] or [(None, None)]


def convertir_complement(numero: int, ligne: dict) -> list[dict]:
    """Constats d'un enregistrement lu sans Plaso. Aucun si son XML est absent ou illisible."""
    try:
        evenement = ET.fromstring(ligne["xml"] or "")  # noqa: S314 : ni réseau ni entité externe.
    except (ET.ParseError, ValueError):
        return []
    systeme = evenement.find(f"{ESPACE}System")
    if systeme is None:
        return []

    def valeur(nom: str, attribut: str | None = None) -> str | None:
        element = systeme.find(ESPACE + nom)
        if element is None:
            return None
        return element.get(attribut) if attribut else element.text

    textes = (
        e.text.strip()
        for partie in evenement if partie is not systeme
        for e in partie.iter() if e.text and e.text.strip()
    )  # fmt: skip
    donnees = {
        "source": valeur("Provider", "Name"), "evenement": _nombre(valeur("EventID")),
        "enregistrement": _nombre(valeur("EventRecordID")), "ordinateur": valeur("Computer"),
        "utilisateur": valeur("Security", "UserID"), "journal": ligne["journal"], "resume": "",
        "valeurs": _couper("\n".join(textes)), "recupere": False,
        "lecture": HORS_PLASO,
    }  # fmt: skip
    return [
        {
            "type": "evenement", "date": date, "type_date": genre,
            "sources": [{"fichier": f"bruts/{COMPLEMENTS}", "ligne": numero}], "donnees": donnees,
        }
        for date, genre in _dates(valeur("TimeCreated", "SystemTime"), ligne["ecrit_le"])
    ]  # fmt: skip


def lire_complements(chemin: Path) -> Iterator[list[dict]]:
    with chemin.open(encoding="utf-8") as f:
        for numero, ligne in enumerate(f):
            yield convertir_complement(numero, json.loads(ligne))


@dataclass(frozen=True)
class Plaso:
    programmes: Path = Path(sys.executable).parent
    limite: int = CONSTATS_MAX

    def analyser(self, copie: Path, bruts: Path) -> Bilan:
        travail = bruts.parent / "travail"
        travail.mkdir()
        # SQLite trie dans /tmp, trop petit pour un gros serveur, malgré --temporary_directory.
        # Il lit ce réglage à son chargement : l'outil doit le recevoir à son lancement.
        os.environ["SQLITE_TMPDIR"] = str(travail)
        communs = ["--unattended", "--logfile"]
        extraction = lancer(
            "log2timeline", self.programmes / "log2timeline",
            [*communs, "log2timeline.log.gz", "--status_view", "none", "--workers", "2",
             "--temporary_directory", str(travail), "--parsers", ANALYSEURS,
             "--storage-file", "chronologie.plaso", str(rendre_visible(copie, travail))],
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
             "--include_all", "--write", SORTIE, "chronologie.plaso"],
            bruts,
        )  # fmt: skip
        self._verifier(tri, "psort")
        commandes = [extraction, bilan, tri]
        phrases = [f"{evenements} dates relevées par Plaso."]
        ajoutes = 0
        if illisibles:
            commandes.append(self._completer(copie, bruts))
            ajoutes = sum(1 for constats in lire_complements(bruts / COMPLEMENTS) if constats)
        if ajoutes:
            phrases.append(
                f"{ajoutes} enregistrements que Plaso ne sait pas lire ont été lus à part et"
                f" ajoutés : cherchez « {HORS_PLASO} »."
            )
        if manquants := max(illisibles - ajoutes, 0):
            # Le dernier maillon de chaque chemin est le journal lui-même.
            chemins = compteurs.get("warnings_by_path_spec") or {}
            noms = [c.strip().rpartition("location: ")[2].lstrip("/") for c in chemins]
            phrases.append(
                f"{manquants} enregistrements illisibles : il peut manquer des événements."
                f" Journaux touchés : {_nommer(noms)}."
            )
        if abimes := douteux(copie):
            phrases.append(
                f"Illisible ou coupé : {_nommer(abimes)}. Il manque sans doute des événements."
            )
        if evenements + ajoutes > self.limite:
            phrases.append(f"La chronologie s'arrête au plus à {self.limite} événements.")
        ajouts = chain.from_iterable(lire_complements(bruts / COMPLEMENTS) if ajoutes else ())
        complet = not (manquants or abimes) and evenements + ajoutes <= self.limite
        return Bilan(
            "terminee" if complet else "partielle",
            " ".join(phrases),
            islice(chain(ajouts, Conversion(bruts / SORTIE, self.limite)), self.limite),
            {
                "outil": "Plaso", "version": version("plaso"), "moteur": version("moteur-plaso"),
                "commandes": commandes, "analyseurs": ANALYSEURS,
                "compteurs": compteurs, "enregistrements_lus_hors_plaso": ajoutes,
            },
        )  # fmt: skip

    def _completer(self, copie: Path, bruts: Path) -> dict:
        """Un échec ici ne perd rien : les enregistrements restent annoncés comme illisibles."""
        execution = lancer(
            "complements", self.programmes / "python",
            ["-m", "moteur_plaso.complements", str(copie), "chronologie.plaso"], bruts,
        )  # fmt: skip
        lignes = (bruts / "complements.json").read_bytes()
        # Un arrêt brutal peut laisser une dernière ligne coupée.
        (bruts / COMPLEMENTS).write_bytes(lignes[: lignes.rfind(b"\n") + 1])
        (bruts / "complements.json").unlink()
        return execution

    def _verifier(self, execution: dict, nom: str) -> None:
        if execution["code"] != 0:
            raise Echec(f"Plaso s'est arrêté ({nom}). Le détail est dans les sorties brutes.")


def principal() -> None:
    servir(Plaso().analyser)
