"""Calcule l'empreinte SHA-256 des programmes d'un disque, pour les retrouver dans une autre preuve.

Lancé comme un outil à part : une seule commande au manifeste, et une annulation l'arrête en entier.
Le contenu passe par la mémoire, bloc par bloc : aucun programme n'est écrit ni exécuté."""

import hashlib
import json
import re
import subprocess
import sys
import time
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SORTIE = "empreintes.txt"
OCTETS_MAX = 100 * 1024**2
FICHIERS_MAX = 20_000
DELAI = 15 * 60
BLOC = 1024**2
LUS_ENSEMBLE = 2
PROGRAMME = re.compile(
    r"\.(exe|com|scr|msi|ps1|bat|cmd|vbs|vbe|js|jse|wsf|hta|jar)$", re.IGNORECASE
)
BIBLIOTHEQUE = re.compile(r"\.(dll|sys)$", re.IGNORECASE)
DE_WINDOWS = re.compile(r"/windows/", re.IGNORECASE)
# Les doubles que Windows garde pour ses mises à jour.
RESERVE = re.compile(r"/windows/(winsxs|servicing)/", re.IGNORECASE)


def choisir(fichiers: Iterable[dict]) -> list[dict]:
    """Programmes à lire, ceux qui sont hors de Windows d'abord.

    Les bibliothèques de Windows sont écartées : des milliers, soit des gigaoctets à relire."""
    # Un même fichier peut avoir plusieurs chemins (liens physiques) : il n'est lu qu'une fois.
    choisis = {
        (d["partition"], d["entree"]): {
            nom: d[nom] for nom in ("partition", "entree", "chemin")
        }
        for d in fichiers
        if d["nature"] == "fichier" and not d["efface"] and 0 < (d["octets"] or 0) <= OCTETS_MAX
        and not RESERVE.match(d["chemin"])
        and (
            PROGRAMME.search(d["chemin"])
            or BIBLIOTHEQUE.search(d["chemin"]) and not DE_WINDOWS.match(d["chemin"])
        )
    }  # fmt: skip
    return sorted(choisis.values(), key=lambda d: bool(DE_WINDOWS.match(d["chemin"])))


def calculer(icat: str, copie: str, secteur: int, d: dict) -> str | None:
    """None si le contenu ne se lit pas. Un fichier compressé par Windows 10 (« CompactOS ») ne rend
    que des zéros : son empreinte serait fausse."""
    calcul, lus, vide = hashlib.sha256(), 0, True
    arguments = [
        "/usr/bin/prlimit", "--cpu=120", icat, "-o", str(d["partition"]), "-b", str(secteur),
        copie, d["entree"],
    ]  # fmt: skip
    with subprocess.Popen(  # noqa: S603
        arguments, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL
    ) as p:
        while bloc := p.stdout.read(BLOC):
            calcul.update(bloc)
            lus += len(bloc)
            vide = vide and bloc.count(0) == len(bloc)
            if lus > OCTETS_MAX:
                p.kill()
                return None
    return None if p.returncode or vide else calcul.hexdigest()


def principal() -> None:
    """Usage : empreintes ICAT COPIE LISTE. Écrit une ligne JSON par programme de la liste."""
    icat, copie, liste = sys.argv[1:]
    demande = json.loads(Path(liste).read_text(encoding="utf-8"))
    limite = time.monotonic() + DELAI

    def lire(d: dict) -> dict:
        if time.monotonic() > limite:
            return d | {"sha256": None, "motif": "delai"}
        sha256 = calculer(icat, copie, demande["secteurs"][str(d["partition"])], d)
        return d | {"sha256": sha256, "motif": None if sha256 else "illisible"}

    with ThreadPoolExecutor(LUS_ENSEMBLE) as equipe:
        for lu in equipe.map(lire, demande["fichiers"]):
            print(json.dumps(lu))


def lire_sortie(chemin: Path) -> Iterator[tuple[int, dict]]:
    with chemin.open(encoding="utf-8") as f:
        for numero, ligne in enumerate(f):
            yield numero, json.loads(ligne)


if __name__ == "__main__":
    principal()
