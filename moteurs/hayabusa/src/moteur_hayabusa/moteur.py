"""Moteur des journaux Windows : lance Hayabusa et rend ses alertes au format commun."""

import json
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from importlib.metadata import version
from itertools import chain
from pathlib import Path

from .echange import Bilan, Echec, lancer, servir
from .journaux import preparer, probleme

SORTIE = "alertes.jsonl"
INFORMATION = "informational"
GRAVITES = ("critical", "high", "medium", "low")
CONSTATS_MAX = 20_000
DETAILS_MAX = 2_000
FICHIER_EN_ERREUR = re.compile(r"(?:EventFile|Failed to open evtx file): (.+)")


def lire_auteurs(regles: Path) -> dict[str, str]:
    """La licence des règles demande de citer l'auteur avec chaque alerte."""
    auteurs = {}
    for fichier in regles.rglob("*.yml"):
        champs = {}
        with fichier.open(encoding="utf-8", errors="replace") as f:
            for ligne in f:
                nom, _, valeur = ligne.partition(":")
                if nom in ("id", "author"):
                    champs.setdefault(nom, valeur.split(" #")[0].strip().strip("'\""))
        if "id" in champs:
            auteurs.setdefault(champs["id"], champs.get("author", ""))
    return auteurs


def _details(champs: dict | str) -> str:
    if not isinstance(champs, dict):
        return str(champs)
    return "\n".join(
        f"{nom} : {valeur}" for nom, valeur in champs.items() if valeur not in ("", "-")
    )


def convertir(
    lignes: list[tuple[int, dict]], noms: dict[str, str], auteurs: dict[str, str]
) -> Iterator[dict]:
    for numero, a in lignes:
        # Une règle de corrélation réunit plusieurs événements : certains champs sont absents.
        details = _details(a.get("AllFieldInfo", ""))
        if len(details) > DETAILS_MAX:
            details = details[:DETAILS_MAX] + "\n(suite dans la sortie brute)"
        yield {
            "type": "alerte", "date": a.get("Timestamp"), "type_date": "evenement",
            "sources": [{"fichier": f"bruts/{SORTIE}", "ligne": numero}],
            "donnees": {
                "gravite": a["Level"], "regle": a.get("RuleTitle"), "ordinateur": a.get("Computer"),
                "canal": a.get("Channel"), "evenement": a.get("EventID"),
                "enregistrement": a.get("RecordID"),
                "journal": noms.get(Path(a.get("EvtxFile", "")).parent.name, ""),
                "techniques": ", ".join(a.get("MitreTags", [])),
                "auteurs_de_la_regle": auteurs.get(a.get("RuleID"), ""),
                "id_regle": a.get("RuleID"),
                "details": details,
            },
        }  # fmt: skip


def _alertes(sortie: Path) -> Iterator[tuple[int, dict]]:
    with sortie.open(encoding="utf-8", errors="replace") as f:
        for numero, ligne in enumerate(f):
            if ligne.strip():
                yield numero, json.loads(ligne)


def _cle(alerte: dict) -> tuple[str, str]:
    return alerte["Level"], str(alerte.get("RuleTitle"))


def partager(par_regle: Counter, place: int) -> dict[tuple[str, str], int]:
    """Nombre d'alertes à garder par règle, les règles les plus rares d'abord et en entier.

    Des milliers d'échecs de connexion ne doivent pas cacher un unique ajout d'administrateur."""
    parts = {}
    for rang, (regle, nombre) in enumerate(reversed(par_regle.most_common())):
        parts[regle] = min(nombre, place // (len(par_regle) - rang))
        place -= parts[regle]
    return parts


def lire_alertes(sortie: Path) -> tuple[list[tuple[int, dict]], Counter, dict[str, int]]:
    """Les alertes à montrer, des plus graves aux moins graves, leur nombre par gravité, et le
    total de chaque règle montrée en partie."""
    nombres: Counter = Counter()
    par_regle: Counter = Counter()
    for _, alerte in _alertes(sortie):
        nombres[alerte["Level"]] += 1
        if alerte["Level"] != INFORMATION:
            par_regle[_cle(alerte)] += 1
    parts = partager(par_regle, CONSTATS_MAX)
    coupees = {cle[1]: n for cle, n in par_regle.most_common() if n > parts[cle]}
    # Une place par alerte de chaque règle, prise par les plus anciennes.
    gardees: dict[tuple[str, str], list] = {cle: [] for cle in par_regle}
    for numero, alerte in _alertes(sortie):
        if alerte["Level"] != INFORMATION:
            cle = _cle(alerte)
            if len(gardees[cle]) < parts[cle]:
                gardees[cle].append((numero, alerte))

    def ordre(a: tuple[int, dict]) -> tuple:
        # Une gravité inconnue passe en tête : elle ne doit pas disparaître sans être vue.
        gravite = a[1]["Level"]
        rang = GRAVITES.index(gravite) if gravite in GRAVITES else -1
        return rang, a[1].get("Timestamp", ""), a[0]

    return sorted(chain.from_iterable(gardees.values()), key=ordre), nombres, coupees


def _lister(coupees: dict[str, int]) -> str:
    """Des plus fréquentes aux plus rares."""
    regles = [f"{regle} ({nombre} en tout)" for regle, nombre in coupees.items()]
    return ", ".join(regles[:5]) + (f" et {len(regles) - 5} autres" if len(regles) > 5 else "")


def _nommer(noms: Iterable[str]) -> str:
    noms = sorted(set(noms))
    return ", ".join(noms[:5]) + (f" et {len(noms) - 5} autres" if len(noms) > 5 else "")


def journaux_douteux(travail: Path, noms: dict[str, str], erreurs: str) -> set[str]:
    douteux = {noms[d] for d in noms if probleme(travail / d / "journal.evtx")}
    signales = {Path(c.strip()).parent.name for c in FICHIER_EN_ERREUR.findall(erreurs)}
    return douteux | {noms[d] for d in signales if d in noms}


@dataclass(frozen=True)
class Hayabusa:
    dossier: Path = Path("/opt/hayabusa")

    def analyser(self, copie: Path, bruts: Path) -> Bilan:
        travail = bruts.parent / "travail"
        noms = preparer(copie, travail)
        regles = self.dossier / "rules"
        execution = lancer(
            "hayabusa", self.dossier / "hayabusa",
            ["dfir-timeline", "--directory", str(travail), "--rules", str(regles),
             "--rules-config", str(regles / "config"), "--no-wizard", "--quiet", "--no-color",
             "--no-summary", "--disable-abbreviations", "--iso-8601", "--output-type", "jsonl",
             "--profile", "all-field-info-verbose", "--output", SORTIE],
            bruts,
        )  # fmt: skip
        if execution["code"] != 0 or not (bruts / SORTIE).is_file():
            raise Echec("Hayabusa s'est arrêté en erreur. Le détail est dans les sorties brutes.")
        alertes, nombres, coupees = lire_alertes(bruts / SORTIE)
        erreurs = "".join(
            p.read_text(encoding="utf-8", errors="replace") for p in bruts.glob("logs/*.log")
        )
        douteux = journaux_douteux(travail, noms, erreurs)
        return Bilan(
            "partielle" if douteux or erreurs else "terminee",
            self._message(len(noms), len(alertes), nombres, coupees, douteux, bool(erreurs)),
            convertir(alertes, noms, lire_auteurs(regles)),
            {
                "outil": "Hayabusa",
                "version": (self.dossier / "VERSION").read_text().strip(),
                "moteur": version("moteur-hayabusa"), "commandes": [execution],
                "journaux": noms, "alertes_par_gravite": nombres,
            },
        )  # fmt: skip

    def _message(
        self, journaux: int, montrees: int, nombres: Counter, coupees: dict[str, int],
        douteux: set[str], erreurs: bool,
    ) -> str:  # fmt: skip
        phrases = [f"{journaux} journal lu." if journaux == 1 else f"{journaux} journaux lus."]
        if douteux:
            phrases.append(
                f"Illisible ou incomplet : {_nommer(douteux)}. L'absence d'alerte n'y prouve rien."
            )
        elif erreurs:
            phrases.append("Hayabusa a signalé des erreurs, gardées dans les sorties brutes.")
        if not montrees:
            phrases.append("Aucune alerte.")
        if (total := sum(nombres.values()) - nombres[INFORMATION]) > montrees:
            phrases.append(
                f"{montrees} alertes sur {total} sont ici. Règles trop fréquentes, montrées en"
                f" partie, les plus anciennes d'abord : {_lister(coupees)}."
            )
        if information := nombres[INFORMATION]:
            phrases.append(f"{information} alertes d'information restent dans la sortie brute.")
        return " ".join(phrases)


def principal() -> None:
    servir(Hayabusa().analyser)
