"""Moteur des journaux de serveurs web : une ligne par requête, un résumé par visiteur."""

import contextlib
import gzip
import io
import re
import tarfile
import zipfile
import zlib
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from importlib.metadata import version
from itertools import chain, islice
from pathlib import Path
from typing import BinaryIO

from .echange import Bilan, Echec, _verifier_annulation, maintenant, servir
from .formats import Lecteur, Requete, reconnaitre
from .indices import chercher, est_script

REQUETES_MAX = 300_000
CLIENTS_MAX = 10_000
FICHIERS_MAX = 5_000
# Une archive piégée peut se déplier sans fin.
OCTETS_MAX = 50 * 1024**3
LIGNE_MAX = 64 * 1024
LIGNES_RECONNUES = 50
LISTE_MAX = 10
# Un visiteur ordinaire suit des liens : il ne demande pas vingt scripts qui n'existent pas.
SCRIPTS_ABSENTS = 20
SORTIE = "requetes.txt"
ILLISIBLE = (
    OSError,
    EOFError,
    ValueError,
    RuntimeError,
    zlib.error,
    zipfile.BadZipFile,
    tarfile.TarError,
)


@dataclass
class Lecture:
    """Ce qui a été lu et ce qui ne l'a pas été."""

    journaux: list[str] = field(default_factory=list)
    autres: list[str] = field(default_factory=list)
    abimes: list[str] = field(default_factory=list)
    requetes: int = 0
    incomprises: int = 0
    octets: int = 0
    lignes: int = 0


@dataclass
class Client:
    requetes: int = 0
    refusees: int = 0
    premiere: datetime | None = None
    derniere: datetime | None = None
    premiere_ligne: int = 0
    logiciels: Counter = field(default_factory=Counter)
    indices: Counter = field(default_factory=Counter)
    absents: set[str] = field(default_factory=set)

    def noter(self, r: Requete, indices: tuple[str, ...], ligne: int) -> None:
        self.premiere_ligne = ligne if not self.requetes else self.premiere_ligne
        self.requetes += 1
        self.refusees += r.statut >= 400
        self.premiere = min(self.premiere or r.date, r.date)
        self.derniere = max(self.derniere or r.date, r.date)
        logiciel = (r.logiciel or "non annoncé")[:300]
        # Un attaquant peut annoncer un nom différent à chaque requête.
        if logiciel in self.logiciels or len(self.logiciels) < 100:
            self.logiciels[logiciel] += 1
        self.indices.update(indices)
        if r.statut == 404 and len(self.absents) < SCRIPTS_ABSENTS and est_script(r.adresse):
            self.absents.add(r.adresse.partition("?")[0])
            if len(self.absents) == SCRIPTS_ABSENTS:
                self.indices[f"au moins {SCRIPTS_ABSENTS} scripts absents demandés"] = 1


def _lignes(f: BinaryIO, lecture: Lecture) -> Iterator[str]:
    while bloc := f.readline(LIGNE_MAX):
        lecture.octets += len(bloc)
        lecture.lignes += 1
        if lecture.lignes % 10_000 == 0:
            _verifier_annulation()
        if lecture.octets > OCTETS_MAX:
            raise Echec("Les journaux dépliés dépassent 50 Go : déposez-les en plusieurs fois.")
        yield bloc.decode("utf-8", errors="replace").rstrip("\r\n").replace("\0", "")


def _deplier(f: BinaryIO) -> BinaryIO:
    f = f if isinstance(f, io.BufferedReader) else io.BufferedReader(f)
    return gzip.GzipFile(fileobj=f) if f.peek(2)[:2] == b"\x1f\x8b" else f


def _est_un_tar(copie: Path) -> bool:
    try:
        return tarfile.is_tarfile(copie)
    except ILLISIBLE:
        return False


def _fichiers(copie: Path, lecture: Lecture) -> Iterator[tuple[str, BinaryIO]]:
    if zipfile.is_zipfile(copie):
        try:
            archive = zipfile.ZipFile(copie)
        except ILLISIBLE as e:
            raise Echec("L'archive est abîmée.") from e
        with archive:
            fiches = sorted(archive.infolist(), key=lambda x: x.filename)
            yield from _archive(
                [(x.filename, x) for x in fiches if not x.is_dir()], archive.open, lecture
            )
    elif _est_un_tar(copie):
        with tarfile.open(copie) as archive:
            fiches = []
            try:
                fiches.extend((x.name, x) for x in islice(archive, FICHIERS_MAX * 2) if x.isfile())
            except ILLISIBLE:
                lecture.abimes.append(copie.name)
            yield from _archive(fiches, archive.extractfile, lecture)
    else:
        with copie.open("rb") as f:
            yield copie.name, f


def _archive(fiches: list[tuple], ouvrir: Callable, lecture: Lecture) -> Iterator:
    lecture.abimes += [nom for nom, _ in fiches[FICHIERS_MAX:]]
    for nom, fiche in fiches[:FICHIERS_MAX]:
        try:
            with ouvrir(fiche) as f:
                yield nom, f
        except ILLISIBLE:
            lecture.abimes.append(nom)


def lire(copie: Path, lecture: Lecture) -> Iterator[tuple[str, int, str, Requete]]:
    """Chaque requête, avec son journal, sa ligne dans ce journal et la ligne elle-même."""
    with contextlib.closing(_fichiers(copie, lecture)) as fichiers:
        for nom, brut in fichiers:
            nom = nom.encode("utf-8", errors="replace").decode()[-500:]
            try:
                yield from _lire_un(nom, brut, lecture)
            except ILLISIBLE:
                lecture.abimes.append(nom)


def _lire_un(nom: str, brut: BinaryIO, lecture: Lecture) -> Iterator[tuple[str, int, str, Requete]]:
    lignes = _lignes(_deplier(brut), lecture)
    debut = []
    fin = None
    try:
        debut.extend(islice(lignes, LIGNES_RECONNUES))
    except ILLISIBLE as e:
        fin = e
    lecteur: Lecteur | None = reconnaitre(debut)
    if lecteur is None:
        if fin:
            raise fin
        lecture.autres.append(nom)
        return
    lecture.journaux.append(nom)
    for numero, ligne in enumerate(chain(debut, [] if fin else lignes)):
        if requete := lecteur(ligne):
            lecture.requetes += 1
            yield nom, numero, ligne, requete
        elif ligne.strip() and not ligne.startswith("#"):
            lecture.incomprises += 1
    if fin:
        raise fin


def partager(groupes: Counter, place: int) -> dict:
    """Combien de requêtes garder par groupe. Les groupes avec un indice passent d'abord, puis les
    plus petits : une rafale de milliers d'essais ne doit pas cacher la requête qui a réussi."""
    parts = {}
    ordre = sorted(groupes, key=lambda g: (not g[1], groupes[g], g))
    for avec in (True, False):
        rang = [g for g in ordre if bool(g[1]) is avec]
        for i, g in enumerate(rang):
            parts[g] = min(groupes[g], place // (len(rang) - i))
            place -= parts[g]
    return parts


def _lister(valeurs: Counter) -> str | None:
    noms = [f"{nom} ({nombre})" for nom, nombre in valeurs.most_common(LISTE_MAX)]
    reste = len(valeurs) - LISTE_MAX
    return "\n".join(noms) + (f"\net {reste} autres" if reste > 0 else "") or None


def _client(adresse: str, c: Client) -> dict:
    return {
        "type": "visiteur_web", "date": None, "type_date": None,
        "sources": [{"fichier": f"bruts/{SORTIE}", "ligne": c.premiere_ligne}],
        "donnees": {
            "adresse": adresse, "requetes": c.requetes, "refusees": c.refusees,
            "premiere": c.premiere.isoformat(), "derniere": c.derniere.isoformat(),
            "logiciels": _lister(c.logiciels), "indices": _lister(c.indices),
        },
    }  # fmt: skip


def _requete(nom: str, numero: int, ligne: int, r: Requete, indices: tuple[str, ...]) -> dict:
    return {
        "type": "requete_web", "date": r.date.isoformat(), "type_date": "requete",
        "sources": [{"fichier": f"bruts/{SORTIE}", "ligne": ligne}],
        "donnees": {
            "origine": r.client, "compte": r.compte, "methode": r.methode, "site": r.site,
            "adresse": r.adresse, "statut": r.statut, "octets": r.octets,
            "page_precedente": r.page_precedente, "logiciel": r.logiciel,
            "indices": ", ".join(indices) or None, "journal": nom, "ligne": numero + 1,
        },
    }  # fmt: skip


def _examiner(r: Requete) -> tuple[str, tuple[str, ...], int]:
    return r.client, chercher(r.adresse, r.logiciel, r.page_precedente), r.statut // 100


def _choisir(copie: Path, parts: dict) -> Iterator[dict]:
    """Seconde lecture : les requêtes gardées, dans l'ordre des journaux."""
    pris: Counter = Counter()
    for ligne, (nom, numero, _, r) in enumerate(lire(copie, Lecture())):
        groupe = _examiner(r)
        if pris[groupe] < parts.get(groupe, 0):
            pris[groupe] += 1
            yield _requete(nom, numero, ligne, r, groupe[1])


def analyser(copie: Path, bruts: Path) -> Bilan:
    debut = maintenant()
    lecture, groupes = Lecture(), Counter()
    clients: dict[str, Client] = defaultdict(Client)
    with (bruts / SORTIE).open("w", encoding="utf-8", newline="\n") as sortie:
        for ligne, (_, _, texte, r) in enumerate(lire(copie, lecture)):
            # Les séparateurs rares couperaient une ligne en deux.
            sortie.write(f"{re.sub(r'[\x0b\x0c\x1c-\x1e\x85\u2028\u2029]', ' ', texte)}\n")
            groupe = _examiner(r)
            groupes[groupe] += 1
            clients[r.client].noter(r, groupe[1], ligne)
    if not lecture.journaux:
        raise Echec(
            "Aucun journal de serveur web reconnu. Il faut le journal des accès d'Apache, de nginx"
            " (access.log) ou d'IIS (format W3C), seul, compressé (.gz) ou dans une archive (.zip,"
            " .tar)."
        )
    parts = partager(groupes, REQUETES_MAX)
    ordre = sorted(
        clients, key=lambda a: (-sum(clients[a].indices.values()), -clients[a].requetes, a)
    )
    gardees = sum(parts.values())
    return Bilan(
        "partielle" if lecture.abimes else "terminee",
        _message(lecture, clients, gardees),
        chain((_client(a, clients[a]) for a in ordre[:CLIENTS_MAX]), _choisir(copie, parts)),
        {
            "outil": "Journaux web", "version": version("moteur-web"),
            "moteur": version("moteur-web"), "lecture": {"debut": debut, "fin": maintenant()},
            "commandes": [], "journaux": lecture.journaux[:1000], "ecartes": lecture.autres[:1000],
            "abimes": lecture.abimes[:1000], "requetes": lecture.requetes,
            "lignes_incomprises": lecture.incomprises, "visiteurs": len(clients),
        },
    )  # fmt: skip


def _message(lecture: Lecture, clients: dict[str, Client], gardees: int) -> str:
    suspects = sum(bool(c.indices) for c in clients.values())
    phrases = [
        f"Journaux lus : {len(lecture.journaux)}. Requêtes : {lecture.requetes}."
        f" Visiteurs : {len(clients)}, dont {suspects} avec un indice d'attaque."
    ]
    if gardees < lecture.requetes:
        phrases.append(
            f"{gardees} requêtes sont ici, celles avec un indice d'abord. Les autres sont comptées"
            " dans les visiteurs et gardées dans la sortie brute."
        )
    if len(clients) > CLIENTS_MAX:
        phrases.append(f"Seuls {CLIENTS_MAX} visiteurs sont ici, les plus suspects d'abord.")
    if lecture.incomprises:
        phrases.append(f"Lignes incomprises, laissées de côté : {lecture.incomprises}.")
    for noms, defaut in (
        (lecture.abimes, "Fichiers abîmés ou lus en partie"),
        (lecture.autres, "Fichiers qui ne sont pas un journal des accès"),
    ):
        if noms:
            cites = ", ".join(n.rpartition("/")[2][-100:] for n in noms[:3])
            phrases.append(f"{defaut} : {len(noms)} ({cites}).")
    return " ".join(phrases)[:2000]


def principal() -> None:
    servir(analyser)
