"""Moteur mémoire : lance Volatility 3 et rend ses résultats au format commun."""

import contextlib
import json
import logging
import re
import struct
import sys
import tempfile
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path
from urllib.parse import unquote, urlparse

from .conversion import convertir
from .echange import Bilan, Dossiers, empreinte, lancer, servir

COMMANDES = (
    "windows.info", "windows.pslist", "windows.psscan", "windows.cmdline", "windows.netscan",
    "windows.malware.malfind",
)  # fmt: skip
# Sans la table, Volatility la demande à Microsoft. Hors ligne, il nomme l'adresse et renonce.
TABLE_MANQUANTE = re.compile(r"/symbols/([A-Za-z0-9_.]{1,100})/([0-9A-F]{32})([0-9A-Fa-f]{1,8})/")
journal = logging.getLogger("moteur")


def octets_manquants(copie: Path) -> int | None:
    """Ce qui manque à une capture au format de Windows (.dmp), qui annonce sa taille.

    Volatility rend sans rien signaler les processus qu'il trouve dans une capture coupée. Un format
    brut n'annonce rien : la réponse est alors None."""
    with copie.open("rb") as f:
        entete = f.read(0xFA8)
    if len(entete) < 0xFA8 or entete[:8] not in (b"PAGEDU64", b"PAGEDUMP"):
        return None
    return max(struct.unpack_from("<Q", entete, 0xFA0)[0] - copie.stat().st_size, 0)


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
    if manquante := TABLE_MANQUANTE.search(textes):
        nom, guid, age = manquante.groups()
        return (
            f"La table de symboles de cette version de Windows n'est pas installée : {nom}"
            f" {guid}-{age}. Sur le serveur, l'administrateur l'ajoute avec"
            f" « ./gerer.py ajouter-symboles {nom} {guid}-{age} ». Relancez ensuite l'analyse."
        )
    if "symbol_table_name" in textes:
        return "Volatility n'a pas reconnu cette capture : ce n'est pas une mémoire Windows."
    return f"Commandes en échec : {', '.join(echouees)}. Le détail est dans les sorties brutes."


@dataclass(frozen=True)
class Volatility:
    symboles: Path = Path("/symboles")
    # Index des tables de symboles. Le construire prend plusieurs minutes avec le lot complet : il
    # doit survivre à un redémarrage.
    cache: Path = Path("/index")
    # Volatility prépare ici la place d'une table manquante avant de la nommer.
    essai: Path = Path("/tmp/symboles")  # noqa: S108 - propre au conteneur

    def preparer(self) -> None:
        """Construit l'index avant la première demande, avec un fichier vide pour toute capture."""
        journal.info("Index des tables de symboles : début")
        with tempfile.TemporaryDirectory() as dossier:
            amorce = Path(dossier) / "amorce.raw"
            amorce.write_bytes(bytes(8192))
            programme = Path(sys.executable).parent / "vol"
            arguments = self._arguments("windows.info", amorce)
            execution = lancer("index", programme, arguments, Path(dossier))
        journal.info("Index des tables de symboles : prêt en %s s", execution["duree_s"])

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
        manque = octets_manquants(copie)
        phrases = [expliquer(echouees, bruts)] if echouees else []
        if manque:
            phrases.append(
                f"La capture est coupée : il manque {manque} octets. Des processus et des"
                " connexions peuvent manquer."
            )
        etat = "terminee" if not phrases else "partielle" if lues else "echouee"
        if manque is None and lues:
            phrases.append(
                "Ce format n'indique pas la taille de la mémoire : une capture coupée ne se verrait"
                " pas ici. Comparez la taille du fichier à la mémoire de la machine saisie."
            )
        return Bilan(
            etat,
            " ".join(phrases),
            convertir(lues),
            {
                "outil": "Volatility 3", "version": version("volatility3"),
                "moteur": version("moteur-volatility"), "commandes": executions,
                "symboles": self._symboles_utilises(lues.get("windows.info", [])),
            },
        )  # fmt: skip

    def _arguments(self, commande: str, copie: Path) -> list[str]:
        return [
            "--offline", "--quiet", "--renderer", "json", "--symbol-dirs",
            f"{self.essai};{self.symboles}", "--cache-path", str(self.cache),
            "--file", str(copie), commande,
        ]  # fmt: skip

    def _symboles_utilises(self, info: list[dict]) -> dict | None:
        """La table choisie par Volatility : une autre table donnerait d'autres résultats."""
        adresse = next((ligne["Value"] for ligne in info if ligne["Variable"] == "Symbols"), "")
        chemin = Path(unquote(urlparse(adresse.removeprefix("jar:")).path.split("!")[0]))
        if not chemin.is_file() or not chemin.is_relative_to(self.symboles):
            return None
        return {"adresse": adresse, "sha256": empreinte(chemin)}


@contextlib.contextmanager
def signaler_preparation(resultats: Path) -> Iterator[None]:
    """Sans ce signe, un moteur qui range ses tables paraîtrait en panne."""
    signe, fini = resultats / ".prepare", threading.Event()

    def donner_signe() -> None:
        while True:
            signe.touch()
            if fini.wait(5):
                return

    fil = threading.Thread(target=donner_signe, daemon=True)
    fil.start()
    try:
        yield
    finally:
        fini.set()
        fil.join()
        signe.unlink(missing_ok=True)


def principal() -> None:
    moteur = Volatility()
    moteur.essai.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    with signaler_preparation(Dossiers().resultats):
        moteur.preparer()
    servir(moteur.analyser)
