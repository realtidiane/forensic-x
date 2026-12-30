"""Rend un chemin à partir d'une liste d'éléments de l'Explorateur de Windows (« shell items »).

Windows y range les dossiers ouverts et les fichiers choisis dans une fenêtre, ceux d'une clé USB
retirée ou d'un partage compris."""

import struct
from datetime import UTC, datetime

import pyfwsi

RACINES = {
    "20d04fe0-3aea-1069-a2d8-08002b30309d": "",
    "f02c1a0d-be21-4350-88b0-7367fc96ef3c": "Réseau",
    "208d2c60-3aea-1069-a2d7-08002b30309d": "Réseau",
    "645ff040-5081-101b-9f08-00aa002f954e": "Corbeille",
    "031e4825-7b94-4dc3-b131-e946b44c8dd5": "Bibliothèques",
    "59031a47-3f72-44a7-89c5-5595fe6b30ee": "Dossier personnel",
    "450d8fba-ad25-11d0-98a8-0800361b1103": "Mes documents",
    "374de290-123f-4565-9164-39c4925e467b": "Téléchargements",
    "a8cdff1c-4878-43be-b5fd-f8091c1c60d0": "Documents",
    "b4bfcc3a-db2c-424c-b029-7fe99a87c641": "Bureau",
}
# Le panneau de configuration : des réglages, pas des dossiers.
IGNORES = ("control_panel_category", "control_panel_item", "control_panel_cpl_file")


def elements(octets: bytes) -> list[dict]:
    """Un nom par élément, avec la date et la taille que Windows y a recopiées."""
    liste = pyfwsi.item_list()
    liste.copy_from_byte_stream(octets)
    trouves = []
    for i in range(min(liste.number_of_items, 100)):
        x = liste.get_item(i)
        genre = type(x).__name__
        nom, date, taille = getattr(x, "name", None), None, None
        if genre in IGNORES:
            nom = None
        elif genre == "root_folder":
            nom = RACINES.get(x.shell_folder_identifier or "", "Dossier de Windows")
        elif genre == "file_entry":
            for bloc in x.extension_blocks:
                nom = getattr(bloc, "long_name", None) or nom
            try:
                date = x.modification_time
            except OSError:
                pass  # Windows laisse parfois cette date vide : le nom reste bon.
            # Bit 5 : un fichier ; sinon la taille n'a pas de sens.
            taille = x.file_size if not (x.file_attribute_flags or 0) & 16 else None
        elif genre == "network_location":
            nom = getattr(x, "location", None) or nom
        elif genre == "volume":
            nom = (nom or "").rstrip("\\") or None
        date = date if isinstance(date, datetime) and date.year > 1980 else None
        trouves.append({
            "genre": genre, "nom": nom, "octets": taille,
            "modifie_le": date and date.replace(tzinfo=UTC).isoformat(),
        })  # fmt: skip
    return trouves


def joindre(parent: str, lus: list[dict]) -> str | None:
    """Le chemin complet. None si l'un des éléments n'est pas un dossier ou un fichier."""
    chemin = parent
    for x in lus:
        if x["nom"] is None:
            return None
        # Un partage est déjà donné en entier, « \\\\serveur\\partage ».
        chemin = x["nom"] if x["nom"].startswith("\\\\") else f"{chemin}\\{x['nom']}".strip("\\")
    return chemin


def ordre(octets: bytes | None) -> list[int]:
    """« MRUListEx » : les numéros des entrées, de la plus récente à la plus ancienne."""
    rangs = [n for (n,) in struct.iter_unpack("<I", (octets or b"")[: len(octets or b"") // 4 * 4])]
    return rangs[: rangs.index(0xFFFFFFFF)] if 0xFFFFFFFF in rangs else rangs
