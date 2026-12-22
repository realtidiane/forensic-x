#!/usr/bin/env python3
"""Refuse les preuves, les clés et les gros fichiers dans le dépôt.

Sans argument : contrôle les fichiers suivis. Avec un intervalle Git (a..b) : contrôle chaque
fichier ajouté ou modifié par les commits de l'intervalle, même supprimé ensuite.
"""

import re
import subprocess
import sys
from pathlib import PurePosixPath

TAILLE_MAX = 1_000_000
EXTENSIONS = {
    ".001", ".aff4", ".cle", ".dd", ".dmp", ".e01", ".evtx", ".ex01", ".fxc", ".img", ".key",
    ".l01", ".lime", ".mem", ".p12", ".pcap", ".pcapng", ".pem", ".pfx", ".plaso", ".qcow2",
    ".raw", ".vmdk", ".vmem", ".zip", ".7z", ".dump", ".env",
}  # fmt: skip
SECRETS = re.compile(
    rb"-----BEGIN [A-Z ]*PRIVATE KEY-----|\bgh[pousr]_[A-Za-z0-9]{36}|\bgithub_pat_\w{22}"
    rb"|\bAKIA[0-9A-Z]{16}\b|\bsk-ant-[\w-]{20}"
)


def git(*args: str) -> bytes:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def fichiers(revisions: list[str]) -> set[tuple[str, str]]:
    """Renvoie les couples (objet Git, chemin) à contrôler."""
    trouves = set()
    if revisions:
        sortie = git("log", "--format=", "--raw", "-z", "--no-abbrev", "-m", "--root",
                     "--no-renames", "--diff-filter=AM", *revisions)  # fmt: skip
        champs = sortie.decode().split("\0")
        for meta, chemin in zip(champs[::2], champs[1::2], strict=False):
            trouves.add((meta.split()[3], chemin))
    else:
        for ligne in filter(None, git("ls-files", "-s", "-z").decode().split("\0")):
            meta, chemin = ligne.split("\t", 1)
            trouves.add((meta.split()[1], chemin))
    return trouves


def main() -> int:
    refus = []
    for objet, chemin in sorted(fichiers(sys.argv[1:]), key=lambda x: x[1]):
        nom = PurePosixPath(chemin).name.lower()
        if nom == ".env" or PurePosixPath(nom).suffix in EXTENSIONS:
            refus.append(f"{chemin} : type de fichier interdit")
        elif int(git("cat-file", "-s", objet)) > TAILLE_MAX:
            refus.append(f"{chemin} : plus de {TAILLE_MAX} octets")
        elif SECRETS.search(git("cat-file", "blob", objet)):
            refus.append(f"{chemin} : contient une clé ou un jeton")
    for ligne in refus:
        print(ligne, file=sys.stderr)
    return 1 if refus else 0


if __name__ == "__main__":
    sys.exit(main())
