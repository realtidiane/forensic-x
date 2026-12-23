"""Compile les règles YARA à la construction de l'image."""

import sys
from pathlib import Path

import yara_x


def compiler(source: Path, cible: Path) -> None:
    compilateur = yara_x.Compiler()
    compilateur.add_source(source.read_text(encoding="utf-8"))
    with cible.open("wb") as f:
        compilateur.build().serialize_into(f)


if __name__ == "__main__":
    compiler(Path(sys.argv[1]), Path(sys.argv[2]))
