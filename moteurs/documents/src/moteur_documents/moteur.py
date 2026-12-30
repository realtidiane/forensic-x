"""Moteur des courriels et des documents : chaque fichier est lu dans un processus isolé."""

import hashlib
import json
import multiprocessing
import re
import resource
import shutil
import sys
import zipfile
from collections import Counter, deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from importlib.metadata import version
from pathlib import Path

from .bureautique import LECTEURS, fiche
from .echange import Bilan, Echec, _verifier_annulation, maintenant, servir
from .lu import Element, Illisible, Sortie, en_json
from .nature import NOMS, extension, reconnaitre, trompeuse
from .texte import EXTRAIT_MAX, liens

PROFONDEUR_MAX = 4
ELEMENTS_MAX = 200_000
CONSTATS_MAX = 900_000
# Tout ce qu'une analyse peut déplier, puis ce qu'elle garde des pièces jointes.
DEPLIE_MAX = 40 * 1024**3
GARDE_MAX = 4 * 1024**3
MEMOIRE_MAX = 3 * 1024**3
DELAI = 30 * 60
BRUTS = {"courriel": "courriels.txt", "document": "documents.txt"}
AUTRES = "traces.txt"
# Le moteur disque les rend déjà, avec leurs dates ou leur empreinte.
DEJA_CONNUS = {"inconnu", "vide", "exe", "regf", "evtx"}
# Deux copies du même fichier, dont celle d'un cliché de Windows, répètent les mêmes traces.
REPETES = {"fichier_ouvert", "corbeille", "fichier_en_ligne", "execution_programme",
           "visite_web", "telechargement_web", "message", "appel", "contact"}  # fmt: skip
LIEU = ("fichier", "partition", "entree", "efface", "cliche_du")
ARCHIVES = {"zip", "tar", "7z", "rar", "cab", "iso", "gz", "bz2", "xz", "apk", "jar", "epub", "ab"}
TRACES = {"lnk", "prefetch", "edb", "liste_auto", "liste_fixe"}
BOITES = {"pst", "mbox", "eml", "msg"}
BIBLIOTHEQUES = (
    "libpff-python", "liblnk-python", "libscca-python", "libesedb-python", "olefile", "pillow",
    "pypdf", "xlrd",
)  # fmt: skip


@dataclass
class Compte:
    natures: Counter = field(default_factory=Counter)
    types: Counter = field(default_factory=Counter)
    notes: list[str] = field(default_factory=list)
    illisibles: list[str] = field(default_factory=list)
    effaces_abimes: list[str] = field(default_factory=list)
    trompeurs: int = 0
    recuperes: int = 0
    elements: int = 0
    # Traces déjà rendues, avec le fichier qui les portait.
    faits: dict[int, str] = field(default_factory=dict)
    # Le chemin d'origine de chaque élément de la corbeille.
    corbeille: dict[str, str] = field(default_factory=dict)

    def origine(self, chemin: str) -> str | None:
        """D'où vient un fichier de la corbeille, que Windows a renommé « $R… » ou « Dc1… »."""
        m = re.match(r"(/(?:\$Recycle\.Bin|RECYCLER)/[^/]+/(?:\$R|D)[^/]+)(/.*)?$", chemin, re.I)
        avant = m and self.corbeille.get(m[1].lower())
        return avant and avant + (m[2] or "").replace("/", "\\")


def _document(sortie: Sortie, chemin: Path, nature: str) -> None:
    e = sortie.element
    with chemin.open("rb") as f:
        empreinte = hashlib.file_digest(f, "sha256").hexdigest()
    faux = trompeuse(e.nom, nature)
    base = {
        **e.place(), "origine": e.origine, "contenu": NOMS[nature],
        "extension_trompeuse": faux or None, "octets": chemin.stat().st_size, "sha256": empreinte,
        "courriel_sujet": (e.courriel or {}).get("sujet"),
        "courriel_de": (e.courriel or {}).get("de"),
        "courriel_date": (e.courriel or {}).get("date"),
    }  # fmt: skip
    if faux:
        ext = extension(e.nom)
        sortie.ecrire("trompeur", {"nom": e.nom})
        base["remarque"] = f"Le nom annonce .{ext}, le contenu est : {NOMS[nature]}."
    lu, date, type_date, corps = {}, None, None, ""
    if nature in LECTEURS:
        try:
            lu, date, type_date, corps = fiche(LECTEURS[nature](chemin))
        except Illisible as x:
            sortie.ecrire("illisible", {"nom": e.nom, "raison": str(x)})
        except MemoryError:
            raise
        except Exception as x:
            # Un document hostile ou abîmé fait lever n'importe quelle erreur aux bibliothèques.
            sortie.ecrire(
                "illisible", {"nom": e.nom, "raison": f"contenu abîmé, {type(x).__name__}"}
            )
    if corps:
        lu["liens"] = "\n".join(liens(corps, (lu.get("liens") or "").split()))[:EXTRAIT_MAX] or None
    if nature in DEJA_CONNUS and e.disque and not faux:
        # La liste du disque l'a déjà ; ici, il n'apprendrait rien.
        return
    lu |= {"texte": corps[:EXTRAIT_MAX] or None, "texte_coupe": len(corps) > EXTRAIT_MAX or None}
    sortie.constat("document", date, type_date, base | lu)


def lire_element(e: Element, sortie: Sortie) -> str:
    from . import archives, bases, boite, courriels, exports, msg, windows

    chemin = Path(e.chemin)
    nature = reconnaitre(chemin, e.nom)
    if e.profondeur > PROFONDEUR_MAX and nature in ARCHIVES:
        sortie.note("Des archives emboîtées trop profondément n'ont pas été ouvertes.")
        nature = "inconnu"
    lecteurs = {
        "eml": courriels.lire_eml, "mbox": courriels.lire_mbox, "msg": msg.lire_msg,
        "pst": boite.lire_boite, "zip": archives.lire_zip, "tar": archives.lire_tar,
        **dict.fromkeys(("7z", "rar", "cab", "iso"), archives.lire_autre), "lnk": windows.lire_lnk,
        "prefetch": windows.prefetch, "edb": windows.index_de_recherche,
        "liste_auto": windows.liste_automatique, "liste_fixe": windows.liste_epinglee,
        "ab": exports.sauvegarde_adb,
    }  # fmt: skip
    if nature in ("gz", "bz2", "xz"):
        archives.lire_compresse(chemin, sortie, nature)
    elif nature in lecteurs:
        lecteurs[nature](chemin, sortie)
    # Une archive de la preuve elle-même n'est qu'un emballage ; jointe ou trouvée, elle compte.
    if (
        nature in TRACES
        or nature in BOITES
        or (nature in ARCHIVES and nature in lecteurs and not e.profondeur)
    ):
        return nature
    if re.search(r"\$I[^/\\]*$", e.nom) and windows.corbeille(chemin, sortie):
        return "corbeille"
    if re.search(r"(?:^|[/\\])INFO2$", e.nom, re.I) and windows.poubelle_xp(chemin, sortie):
        return "corbeille"
    if nature == "sqlite" and bases.lire_base(chemin, sortie):
        return nature
    if nature == "sms_backup" and exports.sauvegarde_sms(chemin, sortie):
        return nature
    if nature == "ics":
        exports.ics(chemin.read_text("utf-8", "replace")[: 256 * 1024**2], sortie)
        return nature
    if nature in ("texte", "html"):
        with chemin.open("rb") as f:
            debut = f.read(4096)
        if debut.lstrip(b"\xef\xbb\xbf").upper().startswith(b"BEGIN:VCARD"):
            bases.vcard(chemin.read_text("utf-8", "replace")[: 256 * 1024**2], sortie)
            return "vcf"
        nom = e.nom.lower()
        if nom.endswith("sync_log.log") and bases.google_sync(chemin, sortie):
            return nature
        if nom.endswith(".json") and exports.takeout(chemin, sortie):
            return nature
        if (
            nature == "html" and b"mdl-" in debut + _fin(chemin)
            and exports.mon_activite(chemin, sortie)
        ):  # fmt: skip
            return "activite"
    _document(sortie, chemin, nature)
    return nature


def _fin(chemin: Path) -> bytes:
    with chemin.open("rb") as f:
        f.seek(max(chemin.stat().st_size - 4096, 0))
        return f.read(4096)


def _ouvrier(demandes: object, travail: str, place_libre: object) -> None:
    """Le processus isolé. Il lit un élément à la fois et écrit ses trouvailles dans un journal."""
    resource.setrlimit(resource.RLIMIT_AS, (MEMOIRE_MAX, MEMOIRE_MAX))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    sys.setrecursionlimit(3000)
    while demande := demandes.recv():
        fonction, e = demande
        with Path(f"{travail}/journal").open("w", encoding="ascii", newline="\n") as journal:

            def ecrire(quoi: str, valeur: dict, journal: object = journal) -> None:
                journal.write(en_json({"quoi": quoi} | valeur) + "\n")

            sortie = Sortie(Path(travail), e, ecrire, place_libre.value)
            nature = "inconnu"
            try:
                if fonction == "lire":
                    nature = lire_element(e, sortie)
                else:
                    from .boite import recuperer

                    recuperer(Path(e.chemin), sortie)
            except Illisible as x:
                ecrire("illisible", {"nom": e.nom, "raison": str(x)})
            except Exception as x:
                ecrire("illisible", {"nom": e.nom, "raison": f"contenu abîmé, {type(x).__name__}"})
            place_libre.value = sortie.place
        demandes.send(nature)


class Isoloir:
    """Garde un ouvrier vivant. Un ouvrier mort ou trop lent est remplacé pour l'élément suivant."""

    def __init__(self, travail: Path) -> None:
        self.contexte = multiprocessing.get_context("fork")
        self.travail = travail
        self.place = self.contexte.Value("q", DEPLIE_MAX)
        self.ouvrier = self.tuyau = None

    def _demarrer(self) -> None:
        self.tuyau, autre = self.contexte.Pipe()
        self.ouvrier = self.contexte.Process(
            target=_ouvrier, args=(autre, str(self.travail), self.place), daemon=True
        )
        self.ouvrier.start()
        autre.close()

    def fermer(self) -> None:
        if self.ouvrier:
            self.ouvrier.kill()
            self.ouvrier.join()
            self.tuyau.close()
            self.ouvrier = None

    def lire(self, fonction: str, e: Element) -> str | None:
        """La nature du fichier, ou None si l'ouvrier s'est arrêté. Le journal reste lisible."""
        if not self.ouvrier:
            self._demarrer()
        try:
            self.tuyau.send((fonction, e))
            for _ in range(DELAI):
                if self.tuyau.poll(1):
                    return self.tuyau.recv()
                _verifier_annulation()
        except (EOFError, OSError):
            pass
        except BaseException:
            self.fermer()
            raise
        self.fermer()
        return None


def _journal(travail: Path) -> Iterator[dict]:
    chemin = travail / "journal"
    if not chemin.exists():
        return
    with chemin.open(encoding="ascii") as f:
        for ligne in f:
            try:
                yield json.loads(ligne)
            except ValueError:
                # La dernière ligne d'un ouvrier arrêté est coupée.
                return


def _ranger(garde: zipfile.ZipFile, vus: set, e: Element, sha: str, compte: Compte) -> None:
    """Les pièces jointes restent disponibles, sous leur empreinte."""
    chemin = Path(e.chemin)
    if sha in vus or not e.courriel:
        return
    if garde.fp.tell() + chemin.stat().st_size > GARDE_MAX:
        note = "Les pièces jointes dépassent 4 Go : les dernières ne sont pas gardées."
        if note not in compte.notes:
            compte.notes.append(note)
        return
    vus.add(sha)
    garde.write(chemin, sha)


def parcourir(copie: Path, bruts: Path, travail: Path, compte: Compte) -> Iterator[dict]:
    attente = deque([Element(str(copie), copie.name)])
    isoloir = Isoloir(travail)
    lignes = Counter()
    sorties = {n: (bruts / n).open("w", encoding="utf-8", newline="\n")
               for n in (*BRUTS.values(), AUTRES)}  # fmt: skip
    vus: set[str] = set()
    try:
        with zipfile.ZipFile(
            bruts / "pieces-jointes.zip", "w", zipfile.ZIP_DEFLATED, compresslevel=1
        ) as garde:
            while attente:
                e = attente.popleft()
                compte.elements += 1
                nature = isoloir.lire("lire", e)
                yield from _depouiller(e, travail, attente, compte, sorties, lignes, garde, vus)
                if nature is None:
                    compte.illisibles.append(f"{e.nom} (lecture interrompue)")
                compte.natures[nature or "inconnu"] += 1
                if nature == "pst":
                    # Un arrêt pendant la récupération ne coûte que les courriels effacés.
                    fini = isoloir.lire("recuperer", e)
                    yield from _depouiller(e, travail, attente, compte, sorties, lignes, garde, vus)
                    if fini is None:
                        compte.notes.append(
                            f"Récupération des courriels effacés interrompue : {e.nom[-100:]}."
                        )
                if e.profondeur:
                    for suffixe in ("", "-wal", "-shm"):
                        Path(e.chemin + suffixe).unlink(missing_ok=True)
    finally:
        isoloir.fermer()
        for f in sorties.values():
            f.close()


def _lieu(e: Element) -> str:
    """Le chemin d'origine, sans le numéro d'entrée, qui diffère d'un fichier à son voisin."""
    lieu = e.place()
    return f"{lieu['partition']}|{lieu['cliche_du']}|{lieu['fichier']}"


def _depouiller(e: Element, travail: Path, attente: deque, compte: Compte, sorties: dict,
                lignes: Counter, garde: zipfile.ZipFile, vus: set) -> Iterator[dict]:  # fmt: skip
    """Ce que l'ouvrier a écrit : constats, notes et fichiers trouvés."""
    enfants: list[Element] = []
    for x in _journal(travail):
        quoi = x.pop("quoi")
        if quoi == "element":
            enfants.append(Element(**x))
        elif quoi == "note":
            if x["texte"] not in compte.notes and len(compte.notes) < 50:
                compte.notes.append(x["texte"])
        elif quoi == "illisible":
            # Après un effacement, le disque réutilise la place : un contenu abîmé y est normal.
            efface = (e.disque or {}).get("efface")
            liste = compte.effaces_abimes if efface else compte.illisibles
            liste.append(f"{x['nom']} ({x['raison']})")
        elif quoi == "trompeur":
            compte.trompeurs += 1
        elif quoi == "constat" and compte.types.total() < CONSTATS_MAX:
            type_, donnees, deja = x["type"], x["donnees"], x.pop("deja")
            if type_ in REPETES:
                reste = {k: v for k, v in donnees.items() if k not in LIEU}
                cle = hash((type_, x["date"], json.dumps(reste, sort_keys=True)))
                # Deux fois dans le même fichier, ce sont deux faits ; dans deux fichiers, un seul.
                if compte.faits.setdefault(cle, e.chemin) != e.chemin:
                    continue
            if deja:
                continue
            if type_ == "corbeille" and donnees.get("contenu"):
                compte.corbeille[donnees["contenu"].lower()] = donnees["chemin_origine"]
            elif avant := compte.origine(donnees.get("fichier") or ""):
                donnees["chemin_origine"] = avant
            fichier = BRUTS.get(type_, AUTRES)
            sorties[fichier].write(json.dumps(donnees, ensure_ascii=True) + "\n")
            x["sources"] = [{"fichier": f"bruts/{fichier}", "ligne": lignes[fichier]}]
            lignes[fichier] += 1
            compte.types[type_] += 1
            compte.recuperes += bool(donnees.get("recupere"))
            if type_ == "document" and e.courriel:
                _ranger(garde, vus, e, donnees["sha256"], compte)
            yield x
    (travail / "journal").unlink(missing_ok=True)
    # Un journal d'écriture SQLite est posé à côté de sa base, sous le nom que SQLite attend.
    lieux = {_lieu(c): c for c in enfants}
    for c in enfants:
        base = lieux.get(_lieu(c).removesuffix("-wal")) if c.nom.endswith("-wal") else None
        if base:
            Path(c.chemin).rename(f"{base.chemin}-wal")
        elif compte.elements + len(attente) < ELEMENTS_MAX:
            attente.append(c)
        else:
            Path(c.chemin).unlink(missing_ok=True)
            note = f"Plus de {ELEMENTS_MAX} fichiers : les derniers n'ont pas été lus."
            if note not in compte.notes:
                compte.notes.append(note)


def analyser(copie: Path, bruts: Path) -> Bilan:
    debut = maintenant()
    travail = bruts.parent / "travail"
    shutil.rmtree(travail, ignore_errors=True)
    travail.mkdir()
    compte = Compte()
    provisoire = travail / "constats"
    with provisoire.open("w", encoding="ascii", newline="\n") as f:
        for constat in parcourir(copie, bruts, travail, compte):
            f.write(json.dumps(constat) + "\n")
    if not compte.types:
        abimes = compte.illisibles + compte.effaces_abimes
        raison = f" {abimes[0]}." if abimes else ""
        raison += f" {compte.notes[0]}" if compte.notes else ""
        raise Echec(f"Rien n'a pu être lu dans ce fichier.{raison}"[:2000])

    def constats() -> Iterator[dict]:
        with provisoire.open(encoding="ascii") as f:
            for ligne in f:
                yield json.loads(ligne)

    return Bilan(
        "partielle" if compte.illisibles or compte.notes else "terminee", _message(compte),
        constats(),
        {
            "outil": "Courriels et documents", "version": version("moteur-documents"),
            "moteur": version("moteur-documents"), "lecture": {"debut": debut, "fin": maintenant()},
            "commandes": [], "bibliotheques": {
                x: version(x) for x in BIBLIOTHEQUES
            },
            "natures": dict(compte.natures), "constats": dict(compte.types),
            "illisibles": compte.illisibles[:1000],
            "effaces_abimes": compte.effaces_abimes[:1000], "notes": compte.notes,
        },
    )  # fmt: skip


def _message(c: Compte) -> str:
    noms = (("courriel", "courriels"), ("document", "documents et autres fichiers"),
            ("message", "messages"), ("appel", "appels"), ("contact", "contacts"),
            ("visite_web", "pages visitées"), ("telechargement_web", "téléchargements"),
            ("fichier_en_ligne", "traces de stockage en ligne"),
            ("fichier_ouvert", "fichiers ouverts ou raccourcis"),
            ("execution_programme", "exécutions de programmes"),
            ("corbeille", "fichiers mis à la corbeille"),
            ("fichier_indexe", "fichiers vus par l'index de recherche"))  # fmt: skip
    phrases = [f"Fichiers lus : {c.elements}. Trouvé : "
               + ", ".join(f"{c.types[t]} {n}" for t, n in noms if c.types[t]) + "."]  # fmt: skip
    if c.recuperes:
        phrases.append(f"Éléments effacés retrouvés dans les boîtes et les bases : {c.recuperes}.")
    if c.trompeurs:
        phrases.append(f"Fichiers dont le nom cache le vrai contenu : {c.trompeurs}.")
    if c.types.total() >= CONSTATS_MAX:
        phrases.append(f"Seuls les {CONSTATS_MAX} premiers résultats sont ici.")
    if c.illisibles:
        cites = ", ".join(x[-120:] for x in c.illisibles[:3])
        phrases.append(f"Fichiers abîmés ou lus en partie : {len(c.illisibles)} ({cites}).")
    if c.effaces_abimes:
        phrases.append(
            f"Fichiers effacés dont le contenu est abîmé : {len(c.effaces_abimes)}. C'est courant :"
            " leur place sur le disque a pu resservir."
        )
    return " ".join(phrases + c.notes)[:2000]


def principal() -> None:
    servir(analyser)
