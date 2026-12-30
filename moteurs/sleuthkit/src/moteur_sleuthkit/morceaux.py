"""Prépare l'image à ouvrir : sortie d'une archive, rassemblée, ou convertie en image brute.

FTK Imager découpe par défaut une image en morceaux (.E01, .E02… ou .001, .002…), et une machine
virtuelle garde son disque dans un format à elle (VMDK, VHD, VHDX, VDI, QCOW2). Tout vient de la
preuve et peut être piégé : aucun nom ne sert de chemin, et un disque virtuel qui désigne un autre
fichier est refusé."""

import bz2
import contextlib
import gzip
import lzma
import os
import re
import shutil
import signal
import struct
import subprocess
import tarfile
import threading
import zipfile
import zlib
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from types import ModuleType

from .echange import Echec, lancer

E01 = re.compile(r"\.([e-z])(\d\d|[a-z]{2})$", re.IGNORECASE)
NUMERO = re.compile(r"\.(\d{3})$")
SEULE = re.compile(r"\.(dd|raw|img|ima|iso|udf|bin|vmdk|vhdx?|vdi|qcow2?|dmg)$", re.IGNORECASE)
RESERVE = 2 * 1024**3
BLOC = 1024 * 1024
MEMBRES_MAX = 100_000
BSDTAR, QEMU = Path("/usr/bin/bsdtar"), Path("/usr/bin/qemu-img")
ARCHIVES = (b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07")
FLUX = {b"\x1f\x8b": gzip, b"BZh": bz2, b"\xfd7zXZ\0": lzma}
# Des images que rien ici ne sait ouvrir : le dire vaut mieux que « rien reconnu ».
REFUSEES = (
    (b"EVF2", "une image Ex01 (EnCase 7)"), (b"LVF", "une copie de dossiers L01 (EnCase)"),
    (b"ADSEGMENTEDFILE", "une copie de dossiers AD1 (FTK)"), (b"AFF", "une image AFF"),
    (b"ADCRYPT", "une image chiffrée par FTK"),
)  # fmt: skip
CONSEIL = "Refaites-la en E01 ou en image brute, avec FTK Imager par exemple."
# « -rw-r--r--  0 0  0  1024 Mar  3  2015 dossier/image.E01 », comme « ls -l ».
LISTE = re.compile(r"-\S+\s+\d+\s+\S+\s+\S+\s+(\d+)\s+\S+\s+\S+\s+\S+ (.+)$")
PARENT = re.compile(rb"^\s*parentCID\s*=\s*([0-9a-f]+)", re.IGNORECASE | re.MULTILINE)
ETENDUE = re.compile(
    rb'^\s*(?:RW|RDONLY|NOACCESS)\s+\d+\s+(FLAT|SPARSE|ZERO|\w+)(?:\s+"([^"\r\n]*)")?',
    re.IGNORECASE | re.MULTILINE,
)
DESCRIPTEUR = b"# Disk DescriptorFile"
DEPENDANT = (
    "Ce disque de machine virtuelle est un instantané : il dépend d'un autre fichier. Déposez le"
    " disque complet, ou une image faite depuis la machine arrêtée."
)


def preparer(copie: Path, travail: Path) -> Path:
    """Rend le fichier à ouvrir. The Sleuth Kit trouve lui-même les morceaux E01 suivants."""
    with copie.open("rb") as f:
        tete = f.read(16)
    if tete.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(copie) as z:
                tailles = {m.filename: m.file_size for m in z.infolist()}
                copie = _sortir(tailles, _du_zip(z), travail)
        except (zipfile.BadZipFile, NotImplementedError, EOFError, ValueError) as e:
            raise Echec("L'archive est abîmée ou son format n'est pas pris en charge.") from e
        except RuntimeError as e:
            raise Echec("L'archive est protégée par un mot de passe.") from e
    elif tete.startswith(ARCHIVES):
        copie = _sortir(*_de_bsdtar(copie), travail)
    elif module := next((m for signe, m in FLUX.items() if tete.startswith(signe)), None):
        try:
            copie = _du_flux(copie, module, travail)
        except (OSError, EOFError, lzma.LZMAError, zlib.error, tarfile.TarError) as e:
            raise Echec("L'archive est abîmée ou son format n'est pas pris en charge.") from e
    return _convertir(copie, travail)


# --- Archives


def _du_zip(z: zipfile.ZipFile) -> Callable:
    membres = {m.filename: m for m in z.infolist()}
    if any(m.flag_bits & 1 for m in membres.values()):
        raise Echec("L'archive est protégée par un mot de passe.")
    return lambda nom: z.open(membres[nom])


def _de_bsdtar(copie: Path) -> tuple[dict[str, int], Callable]:
    """7z et RAR."""
    try:
        lu = subprocess.run(  # noqa: S603
            [BSDTAR, "-tvf", copie], capture_output=True, timeout=600, stdin=subprocess.DEVNULL
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Echec("Cette archive ne s'ouvre pas.") from e

    @contextmanager
    def ouvrir(nom: str) -> Iterator:
        # Un nom peut contenir des caractères que bsdtar prendrait pour un motif.
        motif = re.sub(r"([\\*?\[\]])", r"\\\1", nom)
        with subprocess.Popen(  # noqa: S603
            [BSDTAR, "-xOf", copie, "--", motif], stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
        ) as p:  # fmt: skip
            try:
                yield p.stdout
                if not p.stdout.read(1) and p.wait():
                    raise Echec("L'archive est abîmée ou protégée par un mot de passe.")
            finally:
                p.kill()

    lignes = lu.stdout.decode("utf-8", "surrogateescape").splitlines()[:MEMBRES_MAX]
    return {m[2]: int(m[1]) for x in lignes if (m := LISTE.match(x))}, ouvrir


def _du_flux(copie: Path, module: ModuleType, travail: Path) -> Path:
    """Un fichier .gz, .bz2 ou .xz : une archive .tar, ou l'image elle-même."""
    with module.open(copie) as f:
        if f.read(512)[257:262] != b"ustar":
            return _sortir({"image.dd": 0}, lambda _: module.open(copie), travail)
    with tarfile.open(copie) as t:
        tailles = {m.name: m.size for m in t if m.isfile()}
        return _sortir(tailles, t.extractfile, travail)


def _rang(m: re.Match) -> int:
    """.E01 à .E99, puis .EAA à .EZZ, puis .FAA… : l'ordre des morceaux d'EnCase."""
    lettre, fin = m[1].upper(), m[2].upper()
    if fin.isdecimal():
        return int(fin)
    return 100 + (ord(lettre) - 69) * 676 + (ord(fin[0]) - 65) * 26 + ord(fin[1]) - 65


def _suite(rangs: dict[int, str], nommer: Callable[[int], str]) -> list[str]:
    """Les morceaux dans l'ordre, si aucun ne manque."""
    if absents := set(range(1, max(rangs) + 1)) - set(rangs):
        noms = ", ".join(nommer(n) for n in sorted(absents)[:10])
        raise Echec(f"Il manque des morceaux de l'image : {noms}.")
    return [rangs[n] for n in sorted(rangs)]


def _choisir(noms: Iterable[str]) -> tuple[str, list[str]]:
    """Le genre de l'image et ses fichiers, dans l'ordre. Une seule image par archive."""
    images: dict[tuple[str, str], dict[int, str]] = {}
    autres = []
    for nom in noms:
        court = PurePosixPath(nom).name
        if nom.endswith("/") or court.startswith("._"):
            continue
        if SEULE.search(court):
            autres.append(nom)
            continue
        for genre, motif, rang in (("e01", E01, _rang), ("brute", NUMERO, lambda m: int(m[1]))):
            m = motif.search(court)
            if m and (genre == "brute" or m[1].upper() == "E" or not m[2].isdecimal()):
                cle = (genre, str(PurePosixPath(nom).parent / motif.sub("", court)).lower())
                images.setdefault(cle, {})[rang(m)] = nom
                break
    # « .txt » n'est pas pris, mais « .EXE » ou « .GIF » ressemblent à un morceau d'EnCase.
    images = {c: r for c, r in images.items() if 1 in r or c[0] == "e01" and min(r) < 100}
    vmdk = [n for n in autres if n.lower().endswith(".vmdk")]
    if len(vmdk) > 1 and len(vmdk) == len(autres) and not images:
        return "vmdk", vmdk
    if len(images) + len(autres) > 1:
        raise Echec("L'archive contient plusieurs images. Déposez-les une par une.")
    if autres:
        return "seule", autres
    if not images:
        raise Echec(
            "L'archive ne contient aucune image de disque reconnue (E01, brute, ISO, VMDK…)."
        )
    (genre, _), rangs = images.popitem()
    if genre == "e01":
        return genre, _suite(rangs, lambda n: f".E{n:02}" if n < 100 else f"n° {n}")
    return genre, _suite(rangs, lambda n: f".{n:03}")


def _faute_de_place(besoin: int, libre: int) -> Echec:
    """« besoin » vaut zéro quand l'archive ne dit pas sa taille une fois ouverte."""
    precision = ""
    if besoin:
        nombres = (
            f" : il faut {(besoin + RESERVE) / 1e9:.1f} Go libres, il en reste {libre / 1e9:.1f}"
        )
        precision = nombres.replace(".", ",")
    return Echec(
        f"Il n'y a pas assez de place sur le serveur pour ouvrir l'image{precision}. Libérez de la"
        " place, puis relancez l'analyse."
    )


def _sortir(tailles: dict[str, int], ouvrir: Callable, travail: Path) -> Path:
    genre, morceaux = _choisir(tailles)
    travail.mkdir(exist_ok=True)
    libre = shutil.disk_usage(travail).free
    besoin = sum(tailles[nom] for nom in morceaux)
    if besoin > libre - RESERVE:
        # Le dire tout de suite, plutôt qu'après avoir rempli le disque.
        raise _faute_de_place(besoin, libre)
    # La taille annoncée peut mentir : seuls les octets écrits comptent.
    reste = libre - RESERVE

    def ecrire(nom: str, cible: Path, mode: str = "xb") -> None:
        nonlocal reste
        with ouvrir(nom) as source, cible.open(mode) as f:
            while bloc := source.read(BLOC):
                reste -= len(bloc)
                if reste < 0:
                    raise _faute_de_place(besoin, libre)
                f.write(bloc)

    if genre == "e01":
        for numero, nom in enumerate(morceaux, 1):
            suffixe = f"E{numero:02}" if numero < 100 else E01.search(nom)[0][1:].upper()
            ecrire(nom, travail / f"image.{suffixe}")
        return travail / "image.E01"
    if genre == "vmdk":
        return _rassembler(morceaux, ecrire, travail)
    for nom in morceaux:
        # Des morceaux d'une image brute, mis bout à bout.
        ecrire(nom, travail / "image", "ab")
    return travail / "image"


# --- Disques de machines virtuelles


def _rassembler(noms: list[str], ecrire: Callable, travail: Path) -> Path:
    """Un VMDK en plusieurs fichiers : un texte décrit les autres. Il est réécrit avec nos noms."""
    dossier = travail / "vmdk"
    dossier.mkdir()
    places = {}
    for numero, nom in enumerate(noms):
        places[PurePosixPath(nom).name] = dossier / f"partie-{numero}.vmdk"
        ecrire(nom, places[PurePosixPath(nom).name])
    descripteurs = {}
    for place in places.values():
        with place.open("rb") as f:
            texte = f.read(1024**2)
        if texte.lstrip().startswith(DESCRIPTEUR):
            descripteurs[place] = texte
    if len(descripteurs) != 1:
        raise Echec("L'archive contient plusieurs disques virtuels. Déposez-les un par un.")
    ((place, texte),) = descripteurs.items()
    _sans_parent(texte)

    def renommer(m: re.Match) -> bytes:
        if m[2] is None:
            return m[0]
        nom = PurePosixPath(m[2].decode("utf-8", "replace").replace("\\", "/")).name
        if nom not in places or places[nom] == place:
            raise Echec(f"Il manque un fichier du disque virtuel : {nom[:100]}.")
        return m[0].replace(b'"' + m[2] + b'"', f'"{places[nom].name}"'.encode())

    place.write_bytes(ETENDUE.sub(renommer, texte))
    return place


def _sans_parent(descripteur: bytes) -> None:
    parent = PARENT.search(descripteur)
    if parent and parent[1].lower() != b"ffffffff":
        raise Echec(DEPENDANT)


def _format(copie: Path) -> str | None:
    """Le format de qemu-img, si c'est un disque virtuel qui se suffit à lui-même."""
    with copie.open("rb") as f:
        tete = f.read(1024)
        if tete.lstrip().startswith(DESCRIPTEUR):
            f.seek(0)
            texte = f.read(1024**2)
            _sans_parent(texte)
            # Écrit par « _rassembler » : ses noms sont les nôtres.
            if copie.parent.name != "vmdk" or not copie.name.startswith("partie-"):
                raise Echec(
                    "Ce fichier .vmdk ne fait que décrire le disque. Déposez-le avec les autres"
                    " fichiers .vmdk, dans une archive .zip."
                )
            return "vmdk"
        if tete.startswith(b"KDMV"):
            debut, secteurs = struct.unpack_from("<QQ", tete, 28)
            f.seek(debut * 512)
            texte = f.read(min(secteurs * 512, 1024**2))
            _sans_parent(texte)
            if len([m for m in ETENDUE.finditer(texte) if m[2] is not None]) > 1:
                raise Echec("Ce disque virtuel est en plusieurs fichiers. Déposez-les en .zip.")
            return "vmdk"
        if tete.startswith(b"QFI\xfb"):
            version, parent = struct.unpack_from(">IQ", tete, 4)
            incompatible = struct.unpack_from(">Q", tete, 72)[0] if version >= 3 else 0
            # Bit 2 : le contenu est dans un autre fichier.
            if parent or incompatible & 4:
                raise Echec(DEPENDANT)
            return "qcow2"
        if tete.startswith(b"vhdxfile"):
            return "vhdx"
        if tete.startswith(b"conectix"):
            if struct.unpack_from(">I", tete, 60)[0] == 4:
                raise Echec(DEPENDANT)
            return "vpc"
        if tete[64:68] == b"\x7f\x10\xda\xbe":
            # 4 : un disque différentiel de VirtualBox.
            if struct.unpack_from("<I", tete, 76)[0] == 4:
                raise Echec(DEPENDANT)
            return "vdi"
        f.seek(max(copie.stat().st_size - 512, 0))
        return "dmg" if f.read(4) == b"koly" else None


def _convertir(copie: Path, travail: Path) -> Path:
    with copie.open("rb") as f:
        tete = f.read(16)
    for signe, nom in REFUSEES:
        if tete.startswith(signe):
            raise Echec(f"Ce fichier est {nom} : ce format ne se lit pas ici. {CONSEIL}")
    format_ = _format(copie)
    if not format_:
        return copie
    travail.mkdir(exist_ok=True)
    cible = travail / "disque-converti"
    fini, trop = threading.Event(), threading.Event()

    def surveiller() -> None:
        # Un petit fichier piégé peut se déplier en téraoctets.
        while not fini.wait(1):
            if shutil.disk_usage(travail).free < RESERVE:
                trop.set()
                for p in Path("/proc").glob("[0-9]*/cmdline"):
                    with contextlib.suppress(OSError):
                        if str(cible).encode() in p.read_bytes():
                            os.kill(int(p.parent.name), signal.SIGKILL)
                return

    garde = threading.Thread(target=surveiller, daemon=True)
    garde.start()
    try:
        # Le format est imposé : qemu-img ne devine rien, et n'ouvre pas de fichier parent.
        fait = lancer(
            "conversion", QEMU, ["convert", "-f", format_, "-O", "raw", str(copie), str(cible)],
            travail,
        )  # fmt: skip
    finally:
        fini.set()
        garde.join()
    if trop.is_set():
        raise Echec("Il n'y a pas assez de place sur le serveur pour ouvrir ce disque virtuel.")
    if fait["code"]:
        raise Echec(
            "Ce disque de machine virtuelle est abîmé, chiffré ou dépend d'un autre fichier."
        )
    return cible
