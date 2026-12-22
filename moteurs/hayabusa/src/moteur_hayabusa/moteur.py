"""Moteur des journaux Windows : lance Hayabusa et rend ses alertes au format commun."""

import json
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from importlib.metadata import version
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


def lire_alertes(sortie: Path) -> tuple[list[tuple[int, dict]], Counter]:
    """Les alertes à montrer, des plus graves aux moins graves, et le nombre par gravité."""
    par_gravite: dict[str, list[tuple[int, dict]]] = {}
    nombres: Counter = Counter()
    with sortie.open(encoding="utf-8", errors="replace") as f:
        for numero, ligne in enumerate(f):
            if not ligne.strip():
                continue
            alerte = json.loads(ligne)
            gravite = alerte["Level"]
            nombres[gravite] += 1
            gardees = par_gravite.setdefault(gravite, [])
            if gravite != INFORMATION and len(gardees) < CONSTATS_MAX:
                gardees.append((numero, alerte))
    # Une gravité inconnue passe en tête : elle ne doit pas disparaître sans être vue.
    ordre = sorted(par_gravite, key=lambda g: GRAVITES.index(g) if g in GRAVITES else -1)
    triees = [
        a
        for g in ordre
        for a in sorted(par_gravite[g], key=lambda a: (a[1].get("Timestamp", ""), a[0]))
    ]
    return triees[:CONSTATS_MAX], nombres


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
        alertes, nombres = lire_alertes(bruts / SORTIE)
        erreurs = "".join(
            p.read_text(encoding="utf-8", errors="replace") for p in bruts.glob("logs/*.log")
        )
        douteux = journaux_douteux(travail, noms, erreurs)
        return Bilan(
            "partielle" if douteux or erreurs else "terminee",
            self._message(len(noms), len(alertes), nombres, douteux, bool(erreurs)),
            convertir(alertes, noms, lire_auteurs(regles)),
            {
                "outil": "Hayabusa",
                "version": (self.dossier / "VERSION").read_text().strip(),
                "moteur": version("moteur-hayabusa"), "commandes": [execution],
                "journaux": noms, "alertes_par_gravite": nombres,
            },
        )  # fmt: skip

    def _message(
        self, journaux: int, montrees: int, nombres: Counter, douteux: set[str], erreurs: bool
    ) -> str:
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
            phrases.append(f"Seules les {montrees} alertes les plus graves sur {total} sont ici.")
        if information := nombres[INFORMATION]:
            phrases.append(f"{information} alertes d'information restent dans la sortie brute.")
        return " ".join(phrases)


def principal() -> None:
    servir(Hayabusa().analyser)
