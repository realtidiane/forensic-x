"""Sort de l'image un seul fichier, que l'analyste a choisi dans la liste, pour l'examiner.

Le nom et le contenu viennent de la preuve : aucun chemin de l'image ne sert à écrire, et le fichier
n'est jamais lancé."""

import hashlib
import json
import re
import shutil
import subprocess
import zipfile
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path

from .echange import Bilan, Echec, lancer, servir
from .journaux import BLOC, CONTENU, RESERVE
from .morceaux import preparer
from .moteur import SECTEUR, lecteur

ARCHIVE = "fichier-extrait.zip"
FICHIER = "bruts/fichier.json"
OCTETS_MAX = 1024**3


@dataclass(frozen=True)
class Demande:
    """Un constat « fichier_disque », tel que le noyau le recopie dans la demande."""

    chemin: str
    entree: str
    partition: int
    octets: int
    efface: bool

    @classmethod
    def lire(cls, precisions: dict) -> "Demande":
        try:
            demande = cls(**{nom: precisions[nom] for nom in cls.__dataclass_fields__})
        except KeyError as e:
            raise Echec("Demande illisible.") from e
        types = {"chemin": str, "entree": str, "partition": int, "octets": int, "efface": bool}
        if (
            any(type(getattr(demande, nom)) is not genre for nom, genre in types.items())
            or not CONTENU.fullmatch(demande.entree)
            or demande.partition < 0
        ):
            raise Echec("Demande illisible.")
        if not 0 < demande.octets <= OCTETS_MAX:
            raise Echec("Ce fichier est vide ou dépasse un gigaoctet : il n'est pas extrait.")
        return demande


@dataclass(frozen=True)
class Extracteur:
    dossier: Path = Path("/usr/local/bin")

    def analyser(self, copie: Path, bruts: Path, precisions: dict | None = None) -> Bilan:
        d = Demande.lire(precisions or {})
        travail = bruts.parent / "travail"
        travail.mkdir(exist_ok=True)
        copie = preparer(copie, travail)
        if shutil.disk_usage(travail).free - RESERVE < 2 * d.octets:
            raise Echec("Il ne reste pas assez de place sur le serveur pour extraire ce fichier.")
        table = lancer("partitions", self.dossier / "mmls", [str(copie)], travail)
        table_lue = (travail / "partitions.json").read_text("utf-8", errors="replace")
        secteur = m[1] if (m := SECTEUR.search(table_lue)) else "512"
        # Un octet de plus que prévu suffit à voir que l'entrée ne correspond plus.
        programme, arguments = lecteur(self.dossier, copie, d.entree, d.partition, int(secteur))
        lecture = lancer(
            "contenu", Path("/usr/bin/prlimit"),
            [f"--fsize={d.octets + 1}", str(programme), *arguments], travail,
        )  # fmt: skip
        contenu = travail / "contenu.json"
        octets = contenu.stat().st_size
        if octets == 0:
            raise Echec("Le contenu de ce fichier n'est plus lisible dans l'image.")
        nom = re.sub(r"[^\w .%()@+-]", "_", d.chemin.rpartition("/")[2])[-150:].strip(" .")
        nom, empreinte = nom or "fichier", hashlib.sha256()
        # Sans date : la même image rend toujours la même archive.
        membre = zipfile.ZipInfo(nom)
        membre.compress_type = zipfile.ZIP_DEFLATED
        with (
            zipfile.ZipFile(bruts / ARCHIVE, "w") as z,
            contenu.open("rb") as source,
            z.open(membre, "w", force_zip64=True) as cible,
        ):
            while bloc := source.read(BLOC):
                empreinte.update(bloc)
                cible.write(bloc)
        entier = lecture["code"] == 0 and octets == d.octets
        donnees = {
            "chemin": d.chemin, "nom": nom, "octets": octets, "octets_attendus": d.octets,
            "sha256": empreinte.hexdigest(), "partition": d.partition, "entree": d.entree,
            "efface": d.efface,
        }  # fmt: skip
        (bruts / "fichier.json").write_text(json.dumps(donnees, ensure_ascii=False) + "\n", "utf-8")
        constat = {
            "type": "fichier_extrait", "date": None, "type_date": None,
            "sources": [{"fichier": FICHIER, "ligne": 0}], "donnees": donnees,
        }  # fmt: skip
        phrases = ["Le fichier est sorti de l'image, sans être lancé."]
        if not entier:
            phrases = [f"Le fichier est sorti en partie : {octets} octets sur {d.octets}."]
        if d.efface:
            phrases.append(
                "Il était effacé : sa place a pu resservir, et son contenu être celui d'un autre."
            )
        return Bilan(
            "terminee" if entier else "partielle", " ".join(phrases), [constat],
            {
                "outil": "The Sleuth Kit", "version": self._version(),
                "moteur": version("moteur-sleuthkit"), "commandes": [table, lecture],
                "archive_du_fichier": f"bruts/{ARCHIVE}",
            },
        )  # fmt: skip

    def _version(self) -> str:
        sortie = subprocess.run(  # noqa: S603
            [self.dossier / "icat", "-V"], capture_output=True, text=True, timeout=30, check=True
        )
        return sortie.stdout.split()[-1]


def principal() -> None:
    servir(Extracteur().analyser)
