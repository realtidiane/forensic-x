"""Moteur mémoire : lance Volatility 3 et rend ses résultats au format commun."""

import json
import sys
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path
from urllib.parse import unquote, urlparse

from .conversion import convertir
from .echange import Bilan, empreinte, lancer, servir

COMMANDES = (
    "windows.info", "windows.pslist", "windows.psscan", "windows.cmdline", "windows.netscan",
)  # fmt: skip


def lire_sortie(execution: dict, bruts: Path) -> list[dict] | None:
    if execution["code"] != 0:
        return None
    try:
        lignes = json.loads((bruts / f"{execution['nom']}.json").read_text(encoding="utf-8"))
    except ValueError:
        return None
    return lignes if isinstance(lignes, list) else None


def expliquer(echouees: list[str], bruts: Path) -> str:
    textes = "".join(
        (bruts / f"{c}.erreurs.txt").read_text(encoding="utf-8", errors="replace") for c in echouees
    )
    if "symbol_table_name" in textes:
        return (
            "Volatility n'a pas reconnu cette capture : ce n'est pas une mémoire Windows, ou la"
            " table de symboles de cette version de Windows n'est pas installée."
        )
    return f"Commandes en échec : {', '.join(echouees)}. Le détail est dans les sorties brutes."


@dataclass(frozen=True)
class Volatility:
    symboles: Path = Path("/symboles")
    cache: Path = Path("/tmp/cache")  # noqa: S108 - propre au conteneur

    def analyser(self, copie: Path, bruts: Path) -> Bilan:
        programme = Path(sys.executable).parent / "vol"
        executions, lues = [], {}
        for commande in COMMANDES:
            execution = lancer(commande, programme, self._arguments(commande, copie), bruts)
            executions.append(execution)
            if (lignes := lire_sortie(execution, bruts)) is not None:
                lues[commande] = lignes
            elif commande == "windows.info":
                # Sans système reconnu, les autres commandes échoueraient de la même façon.
                break
        echouees = [e["nom"] for e in executions if e["nom"] not in lues]
        etat = "terminee" if not echouees else "partielle" if lues else "echouee"
        return Bilan(
            etat,
            expliquer(echouees, bruts) if echouees else "",
            convertir(lues),
            {
                "outil": "Volatility 3", "version": version("volatility3"),
                "moteur": version("moteur-volatility"), "commandes": executions,
                "symboles": self._symboles_utilises(lues.get("windows.info", [])),
            },
        )  # fmt: skip

    def _arguments(self, commande: str, copie: Path) -> list[str]:
        return [
            "--offline", "--quiet", "--renderer", "json", "--symbol-dirs", str(self.symboles),
            "--cache-path", str(self.cache), "--file", str(copie), commande,
        ]  # fmt: skip

    def _symboles_utilises(self, info: list[dict]) -> dict | None:
        """La table choisie par Volatility : une autre table donnerait d'autres résultats."""
        adresse = next((ligne["Value"] for ligne in info if ligne["Variable"] == "Symbols"), "")
        chemin = Path(unquote(urlparse(adresse.removeprefix("jar:")).path.split("!")[0]))
        if not chemin.is_file() or not chemin.is_relative_to(self.symboles):
            return None
        return {"adresse": adresse, "sha256": empreinte(chemin)}


def principal() -> None:
    moteur = Volatility()
    moteur.cache.mkdir(parents=True, exist_ok=True)
    servir(moteur.analyser)
