"""Archives : chaque fichier devient un élément à lire, sous un numéro, jamais sous son nom."""

import bz2
import gzip
import json
import lzma
import subprocess
import tarfile
import tempfile
import zipfile
import zlib
from pathlib import Path

from .lu import Illisible, Sortie

MEMBRES_MAX = 100_000
BSDTAR = "/usr/bin/bsdtar"


def _disque(commentaire: bytes) -> dict | None:
    """Le moteur disque écrit les dates du fichier dans le commentaire de son entrée."""
    try:
        lu = json.loads(commentaire) if commentaire.startswith(b"{") else None
    except ValueError:
        return None
    if not isinstance(lu, dict):
        return None
    return {k: lu.get(k) for k in ("cree_le", "modifie_le", "efface", "cliche_du", "lu")}


def _nom(nom: str) -> str:
    return nom.encode("utf-8", "replace").decode("utf-8", "replace").replace("\0", "")


def lire_zip(chemin: Path, sortie: Sortie) -> None:
    proteges = abimes = 0
    with zipfile.ZipFile(chemin) as z:
        fiches = [x for x in z.infolist() if not x.is_dir()]
        for fiche in fiches[:MEMBRES_MAX]:
            if fiche.flag_bits & 1:
                proteges += 1
                continue
            try:
                with z.open(fiche) as f:
                    sortie.contenu(_nom(fiche.filename), f.read, disque=_disque(fiche.comment))
            except (OSError, EOFError, ValueError, RuntimeError, NotImplementedError,
                    zipfile.BadZipFile, zlib.error, lzma.LZMAError):  # fmt: skip
                abimes += 1
    _dire(sortie, proteges, abimes, len(fiches))


def _dire(sortie: Sortie, proteges: int, abimes: int, total: int) -> None:
    nom = sortie.element.nom[-100:]
    if proteges:
        sortie.note(f"{nom} : {proteges} fichiers protégés par un mot de passe.")
    if abimes:
        sortie.note(f"{nom} : {abimes} fichiers abîmés.")
    if total > MEMBRES_MAX:
        sortie.note(f"{nom} : seuls {MEMBRES_MAX} fichiers sur {total} ont été dépliés.")


def _tar(flux: tarfile.TarFile, sortie: Sortie) -> int:
    lus = 0
    for fiche in flux:
        if fiche.isfile():
            lus += 1
            if lus > MEMBRES_MAX:
                break
            with flux.extractfile(fiche) as f:
                sortie.contenu(_nom(fiche.name), f.read)
    _dire(sortie, 0, 0, lus)
    return lus


def lire_tar(chemin: Path, sortie: Sortie) -> None:
    with tarfile.open(chemin) as t:
        _tar(t, sortie)


def lire_autre(chemin: Path, sortie: Sortie) -> None:
    """7z, RAR, CAB et image de CD : bsdtar les réécrit en tar, lu ici sans passer par le disque."""
    lus = 0
    # Les erreurs vont dans un fichier : un tuyau plein que personne ne lit arrêterait bsdtar.
    with tempfile.TemporaryFile() as journal:
        p = subprocess.Popen(  # noqa: S603
            [BSDTAR, "-cf", "-", "--format=pax", f"@{chemin}"], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=journal,
        )  # fmt: skip
        try:
            with tarfile.open(fileobj=p.stdout, mode="r|") as t:
                lus = _tar(t, sortie)
        except tarfile.TarError as e:
            raise Illisible("archive abîmée ou d'une version inconnue") from e
        finally:
            p.stdout.close()
            p.kill()
            p.wait()
            journal.seek(0)
            erreurs = journal.read(10_000).decode("utf-8", "replace").lower()
            if "encrypt" in erreurs or "passphrase" in erreurs:
                sortie.note(f"{sortie.element.nom[-100:]} : archive protégée par un mot de passe.")
            elif erreurs and lus:
                sortie.note(f"{sortie.element.nom[-100:]} : archive lue en partie.")


def lire_compresse(chemin: Path, sortie: Sortie, nature: str) -> None:
    ouvrir = {"gz": gzip.open, "bz2": bz2.open, "xz": lzma.open}[nature]
    nom = sortie.element.nom
    base = nom.rpartition(".")[0] if "." in nom.replace("\\", "/").rpartition("/")[2] else nom
    if nom.lower().endswith((".tgz", ".tbz", ".txz")):
        base += ".tar"
    with ouvrir(chemin, "rb") as f:
        sortie.contenu(base or nom, f.read)
