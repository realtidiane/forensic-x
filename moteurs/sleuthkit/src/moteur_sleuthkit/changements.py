"""Lit le journal des changements de NTFS ($UsnJrnl).

Il garde le nom et l'heure des fichiers créés, renommés ou effacés, même quand il ne reste rien
d'autre d'eux sur le disque."""

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

JOURNAL = "/$Extend/$UsnJrnl:$J"
# Valeurs de Windows (USN_REASON).
CREATION, EFFACEMENT = 0x100, 0x200
ANCIEN_NOM, NOUVEAU_NOM = 0x1000, 0x2000
FERMETURE = 0x80000000
DOSSIER = 0x10
ACTIONS = {CREATION: "creation", EFFACEMENT: "effacement", NOUVEAU_NOM: "renommage"}
NOM_MAX = 1_000


@dataclass(frozen=True)
class Changement:
    ligne: int
    entree: str
    parent: str
    date: str | None
    raisons: int
    dossier: bool
    nom: str


def lire(sortie: Path) -> Iterator[Changement]:
    """Lignes de « usnjls -m » : version|taille|entrée|parent|usn|date|raisons|…|attributs|nom."""
    with sortie.open(encoding="utf-8", errors="replace", newline="\n") as f:
        for numero, texte in enumerate(f):
            champs = texte.rstrip("\n").split("|", 10)
            if len(champs) != 11:
                continue
            _, _, entree, parent, _, instant, raisons, _, _, attributs, nom = champs
            # usnjls écrit les nanosecondes sans leurs zéros de tête.
            secondes, _, nanosecondes = instant.partition(".")
            nombres = (
                secondes,
                nanosecondes,
                raisons,
                attributs,
                *entree.split("-"),
                *parent.split("-"),
            )
            if not all(x.isdecimal() for x in nombres):
                continue
            date = None
            if int(secondes):
                lue = datetime.fromtimestamp(int(secondes), UTC)
                date = lue.replace(microsecond=min(int(nanosecondes) // 1000, 999_999)).isoformat()
            yield Changement(
                numero, entree, parent, date, int(raisons), bool(int(attributs) & DOSSIER), nom
            )


def _disparus(sortie: Path) -> Callable[[str], bool]:
    """Dit si une entrée a été effacée pendant la période du journal.

    Windows redonne le numéro d'un dossier effacé, avec un numéro de suite plus grand. Sans ce tri,
    un fichier serait rangé dans un dossier qui n'était pas le sien."""
    effaces: set[str] = set()
    suites: dict[str, int] = {}
    for c in lire(sortie):
        if c.raisons & EFFACEMENT:
            effaces.add(c.entree)
        for entree in (c.entree, c.parent):
            numero, _, suite = entree.partition("-")
            suites[numero] = max(suites.get(numero, 0), int(suite or 0))

    def disparu(entree: str) -> bool:
        numero, _, suite = entree.partition("-")
        return entree in effaces or int(suite or 0) < suites.get(numero, 0)

    return disparu


def constats(sortie: Path, fichier: str, dossiers: Mapping[str, str], partition: int) -> Iterator:
    """Une création, un renommage ou un effacement par constat.

    Windows répète les raisons déjà notées jusqu'à la fermeture du fichier : seules les nouvelles
    comptent. `dossiers` donne le chemin actuel d'un dossier d'après son entrée."""
    disparu = _disparus(sortie)

    def chemin(entree: str) -> str | None:
        return None if disparu(entree) else dossiers.get(entree.split("-")[0])

    connues: dict[str, int] = {}
    anciens: dict[str, Changement] = {}
    for c in lire(sortie):
        nouvelles = c.raisons & ~connues.get(c.entree, 0)
        if c.raisons & FERMETURE:
            connues.pop(c.entree, None)
        else:
            connues[c.entree] = c.raisons
        if nouvelles & ANCIEN_NOM:
            anciens[c.entree] = c
        for raison, action in ACTIONS.items():
            if not nouvelles & raison:
                continue
            ancien = anciens.pop(c.entree, None) if raison == NOUVEAU_NOM else None
            lignes = [x.ligne for x in (ancien, c) if x]
            yield {
                "type": "changement_fichier", "date": c.date, "type_date": action,
                "sources": [{"fichier": fichier, "ligne": n} for n in lignes],
                "donnees": {
                    "nom": c.nom[:NOM_MAX], "ancien_nom": ancien.nom[:NOM_MAX] if ancien else None,
                    "ancien_dossier": chemin(ancien.parent) if ancien else None,
                    "dossier": chemin(c.parent), "nature": "dossier" if c.dossier else "fichier",
                    "entree": c.entree, "partition": partition,
                },
            }  # fmt: skip
