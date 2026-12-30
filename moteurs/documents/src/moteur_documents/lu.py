"""Ce qu'un lecteur rend : des constats, et des fichiers trouvés à l'intérieur."""

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

# Un fichier trouvé dans un autre : pièce jointe, membre d'une archive.
CONTENU_MAX = 8 * 1024**3
# Rangé par le moteur disque : volume-PARTITION/entree-ENTREE/chemin d'origine.
PROFIL = re.compile(r"(?:^|/)(?:Users|Documents and Settings|home)/([^/]+)/", re.I)
RANGE = re.compile(r"volume-(\d+)/entree-([\w.-]+)/(.+)", re.S)

HISTORIQUES = {"visite_web", "telechargement_web"}


class Illisible(Exception):
    """Le fichier est abîmé, chiffré, ou d'une version que ce moteur ne lit pas."""


@dataclass(frozen=True)
class Element:
    """Un fichier à lire. `chemin` est notre copie ; `nom` et `origine` viennent de la preuve."""

    chemin: str
    nom: str
    profondeur: int = 0
    # Les noms des archives et des courriels qui le contiennent.
    origine: str | None = None
    # Le courriel qui portait cette pièce jointe.
    courriel: dict | None = None
    # Ses dates sur le disque d'où il vient, et s'il y était effacé.
    disque: dict | None = None

    def situer(self, nom: str) -> dict:
        """Le chemin d'un fichier sur le disque d'où il vient, s'il en vient."""
        m = RANGE.fullmatch(nom)
        if not m:
            return {"fichier": nom, "partition": None, "entree": None}
        return {"fichier": "/" + m[3], "partition": int(m[1]), "entree": m[2]}

    def place(self) -> dict:
        """Où est le fichier, et s'il était effacé ou gardé dans un cliché de Windows."""
        disque = self.disque or {}
        return self.situer(self.nom) | {
            "efface": disque.get("efface"), "cliche_du": disque.get("cliche_du"),
        }  # fmt: skip

    def utilisateur(self) -> str | None:
        """Le compte dont le profil contient ce fichier, d'après son chemin."""
        m = PROFIL.search(self.nom)
        return m and m[1]

    def cree(self) -> datetime | None:
        return _iso_lu((self.disque or {}).get("cree_le"))

    def modifie(self) -> datetime | None:
        return _iso_lu((self.disque or {}).get("modifie_le"))


def _iso_lu(texte: object) -> datetime | None:
    try:
        return datetime.fromisoformat(texte) if isinstance(texte, str) else None
    except ValueError:
        return None


@dataclass
class Sortie:
    """Ouverte dans le processus isolé. Tout y est écrit au fur et à mesure : si le lecteur
    s'arrête, ce qu'il avait déjà lu reste."""

    travail: Path
    element: Element
    ecrire: Callable[[str, dict], None]
    place: int
    notes: list[str] = field(default_factory=list)
    nombre: int = 0
    # Champs ajoutés à chaque constat, et constats déjà rendus : une ligne retrouvée dans une zone
    # libre ne doit pas répéter une ligne présente.
    commun: dict = field(default_factory=dict)
    vus: set[int] | None = None

    def constat(self, type_: str, date: datetime | None, type_date: str | None,
                donnees: dict) -> None:  # fmt: skip
        donnees = self.element.place() | donnees
        if self.vus is not None:
            cle = hash((type_, iso(date), json.dumps(donnees, sort_keys=True)))
            if cle in self.vus:
                return
            self.vus.add(cle)
        donnees |= self.commun
        # Le moteur disque a déjà rendu les lignes présentes de cet historique, pas les effacées.
        deja = type_ in HISTORIQUES and not self.commun and (self.element.disque or {}).get("lu")
        self.ecrire(
            "constat",
            {
                "deja": bool(deja),
                "type": type_, "date": iso(date), "type_date": type_date if date else None,
                "donnees": donnees,
            },
        )  # fmt: skip

    def note(self, texte: str) -> None:
        if texte not in self.notes and len(self.notes) < 20:
            self.notes.append(texte)
            self.ecrire("note", {"texte": texte})

    def contenu(self, nom: str, blocs: Callable[[int], bytes], courriel: dict | None = None,
                disque: dict | None = None) -> str | None:  # fmt: skip
        """Garde un fichier trouvé à l'intérieur, et rend son empreinte."""
        self.nombre += 1
        chemin = self.travail / f"{Path(self.element.chemin).name}-{self.nombre}"
        calcul, octets = hashlib.sha256(), 0
        with chemin.open("wb") as f:
            while bloc := blocs(1024 * 1024):
                octets += len(bloc)
                self.place -= len(bloc)
                if octets > CONTENU_MAX or self.place < 0:
                    chemin.unlink()
                    self.note("Des fichiers trop gros n'ont pas été dépliés.")
                    return None
                calcul.update(bloc)
                f.write(bloc)
        e = self.element
        self.ecrire(
            "element",
            {
                "chemin": str(chemin), "nom": nom[-1000:], "profondeur": e.profondeur + 1,
                "origine": " > ".join(x for x in (e.origine, e.nom) if x)[-2000:],
                "courriel": courriel or e.courriel, "disque": disque,
            },
        )  # fmt: skip
        return calcul.hexdigest()


def iso(date: datetime | None) -> str | None:
    """En UTC. Une date sans fuseau est lue comme de l'UTC."""
    if date is None:
        return None
    try:
        date = date if date.tzinfo else date.replace(tzinfo=UTC)
        date = date.astimezone(UTC)
    except (OverflowError, ValueError):
        return None
    # Une date vide vaut souvent 1601, 1899, 1970 ou 1980 selon le format.
    return date.isoformat() if 1970 < date.year < 2100 else None


def seconde(valeur: float | int | None) -> datetime | None:
    try:
        return datetime.fromtimestamp(valeur, UTC) if valeur else None
    except (OverflowError, ValueError, OSError, TypeError):
        return None


def en_json(valeur: dict) -> str:
    return json.dumps(valeur, ensure_ascii=True)
