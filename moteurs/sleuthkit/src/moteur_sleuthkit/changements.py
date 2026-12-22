"""Lit le journal des changements de NTFS ($UsnJrnl).

Il garde le nom et l'heure des fichiers créés, renommés ou effacés, même quand il ne reste rien
d'autre d'eux sur le disque."""

import mmap
import re
import struct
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
PAGE = 4096
NON_NUL = re.compile(rb"[^\0]")
CONTROLE = re.compile(r"[\x00-\x1f\x7f]")
# Début commun aux versions 2 et 3, puis le reste. La version 3 a des références de 16 octets.
TETE = struct.Struct("<IHH")
SUITE = struct.Struct("<QQIIIIHH")
REFERENCES = {2: 8, 3: 16}
SANS_NOM = 4
SECONDES_1601_1970 = 11_644_473_600


@dataclass(frozen=True)
class Changement:
    ligne: int
    entree: str
    parent: str
    date: str | None
    raisons: int
    dossier: bool
    nom: str


def _reference(octets: bytes) -> str:
    """Numéro de l'entrée, puis nombre de fois où elle a servi."""
    return f"{int.from_bytes(octets[:6], 'little')}-{int.from_bytes(octets[6:8], 'little')}"


def _decoder(octets: bytes, majeure: int, mineure: int) -> str | None:
    """Une ligne de la transcription, ou None si l'enregistrement est abîmé."""
    taille = REFERENCES[majeure]
    fin = TETE.size + 2 * taille + SUITE.size
    if len(octets) < fin:
        return None
    entree, parent = (_reference(octets[x : x + 8]) for x in (TETE.size, TETE.size + taille))
    usn, instant, raisons, source, securite, attributs, longueur, debut = SUITE.unpack_from(
        octets, TETE.size + 2 * taille
    )
    if debut < fin or debut + longueur > len(octets):
        return None
    nom = octets[debut : debut + longueur].decode("utf-16-le", errors="replace")
    secondes, reste = divmod(instant, 10**7)
    unix = max(secondes - SECONDES_1601_1970, 0)
    return (
        f"{majeure}.{mineure}|{len(octets)}|{entree}|{parent}|{usn}|{unix}.{reste * 100}"
        f"|{raisons}|{source}|{securite}|{attributs}|{CONTROLE.sub('^', nom)}\n"
    )


def transcrire(brut: Path, sortie: Path) -> bool:
    """Écrit le contenu de $J en texte, comme « usnjls -m ». Faux s'il est vide ou abîmé.

    usnjls lit le premier flux de $UsnJrnl. Ce n'est pas toujours $J : il ne rend alors rien, sans
    erreur."""
    lus = abimes = position = 0
    with brut.open("rb") as f, sortie.open("w", encoding="utf-8", newline="\n") as s:
        fin = brut.stat().st_size
        if not fin:
            return False
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            while suivant := NON_NUL.search(m, position):
                # Les enregistrements commencent tous les 8 octets et ne passent pas d'une page à
                # l'autre : la fin d'une page est remplie de zéros.
                position = suivant.start() // 8 * 8
                if position + TETE.size > fin:
                    abimes += 1
                    break
                longueur, majeure, mineure = TETE.unpack_from(m, position)
                page = position // PAGE * PAGE + PAGE
                entier = longueur >= TETE.size and position + longueur <= min(page, fin)
                ligne = None
                if entier and majeure in REFERENCES:
                    ligne = _decoder(m[position : position + longueur], majeure, mineure)
                if ligne:
                    s.write(ligne)
                    lus += 1
                elif not entier or majeure != SANS_NOM:
                    abimes += 1
                    longueur = page - position
                position += longueur
    return bool(lus) and not abimes


def lire(sortie: Path) -> Iterator[Changement]:
    """Champs : version, taille, entrée, parent, usn, date, raisons, …, attributs et nom."""
    with sortie.open(encoding="utf-8", errors="replace", newline="\n") as f:
        for numero, texte in enumerate(f):
            champs = texte.rstrip("\n").split("|", 10)
            if len(champs) != 11:
                continue
            _, _, entree, parent, _, instant, raisons, _, _, attributs, nom = champs
            # Les nanosecondes sont écrites sans leurs zéros de tête.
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
