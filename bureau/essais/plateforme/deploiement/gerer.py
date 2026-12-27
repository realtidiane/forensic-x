#!/usr/bin/env python3
"""Les commandes du vrai gerer.py dont l'installation se sert, avec des comptes dans un simple fichier."""

import os
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
COMPTES = ICI / "donnees" / "comptes.txt"
ADMINISTRATEUR = "administrateur"


def keycloak(*_: str) -> None:
    pass


def main() -> None:
    action, *a = sys.argv[1:]
    if action == "preparer":
        if os.getuid() == 0 or (ICI / ".env").exists():
            sys.exit("Refusé, comme le vrai.")
        for d in ("prive/cles", "donnees/copies"):
            (ICI / d).mkdir(mode=0o700, parents=True, exist_ok=True)
        # Sans dossier « symboles », le téléchargement des tables échoue : c'est le cas à essayer.
        if not (ICI / "prive/cles/coffre.cle").exists():
            for n in ("coffre.cle", "scelle.cle", "scelle.pub"):
                (ICI / "prive/cles" / n).write_bytes(os.urandom(32))
        (ICI / ".env").write_text(
            f"FORENSICX_UID={os.getuid()}\nFORENSICX_COPIES={ICI}/donnees/copies\n"
        )
    elif action == "lister-comptes":
        print(COMPTES.read_text() if COMPTES.exists() else "", end="")
    elif action == "creer-compte":
        with COMPTES.open("a") as f:
            f.write(f"{a[0]} : {a[1]} {a[2]}, {a[4]}\n")
        print(f"{a[0]} : mot de passe provisoire PREMIER")
    elif action == "reinitialiser-compte":
        print(f"{a[0]} : mot de passe provisoire SECOND")


if __name__ == "__main__":
    main()
