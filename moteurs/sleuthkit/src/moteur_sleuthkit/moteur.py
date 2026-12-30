"""Moteur disque : liste les partitions et les fichiers d'une image avec The Sleuth Kit."""

import json
import re
import struct
import subprocess
import sys
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from importlib.metadata import version
from itertools import chain, islice
from pathlib import Path

from . import changements, cliches, documents, empreintes, registre, traces, udf
from .echange import Bilan, Echec, lancer, servir
from .image import ouvrir
from .journaux import GENRES, Extraction, extraire
from .morceaux import preparer

CONSTATS_MAX = 1_000_000
PARTITIONS_MAX = 128
CHEMIN_MAX = 4_000
# Un journal des changements piégé pourrait faire écrire icat sans fin.
CHANGEMENTS_OCTETS_MAX = 1024**3
DATE_MAX = 253_402_300_799  # Fin de l'an 9999.
# Attribut de NTFS qui porte le nom du fichier, avec ses propres dates.
ATTRIBUT_NOM = "48"
SANS_FICHIERS = re.compile(r"swap|reserved|bios boot", re.IGNORECASE)
PARTITION = re.compile(r"^\d+:\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)$")
SECTEUR = re.compile(r"^Units are in (\d+)-byte sectors", re.MULTILINE)
ETENDUE = re.compile(r"^(?:Total Range|Total Cluster Range|Block Range): \d+ - (\d+)", re.MULTILINE)
PRESENTE = re.compile(r"^Total Range in Image: \d+ - (\d+)", re.MULTILINE)
SYSTEME = re.compile(r"^File System Type: *(.+?) *$", re.MULTILINE)
VOLUME = re.compile(r"^(?:Volume Name|Volume Label \(Root Directory\)): *(.+?) *$", re.MULTILINE)
SUFFIXE = re.compile(r" \((deleted|deleted-realloc)\)$")
NOM_NTFS = " ($FILE_NAME)"
NATURES = {"r": "fichier", "d": "dossier", "l": "lien"}


@dataclass(frozen=True)
class Partition:
    debut: int
    secteurs: int | None
    secteur: int
    description: str

    @property
    def nom(self) -> str:
        return f"fichiers-{self.debut}"


@dataclass(frozen=True)
class Volume:
    """Une partition dont le système de fichiers est reconnu."""

    partition: Partition
    systeme: str
    nom: str | None
    complet: bool
    coupe: bool
    # None si le volume n'a pas de journal des changements.
    changements_complets: bool | None = None
    # La liste de ses fichiers, dans les sorties brutes.
    liste: str = ""
    # La date du cliché de Windows qui a gardé cet état du volume.
    cliche_du: str | None = None
    # Un disque gravé : le nombre d'états laissés par les gravures, et leurs dates.
    gravures: dict | None = None

    @property
    def ntfs(self) -> bool:
        return self.systeme.upper().startswith("NTFS") and not self.cliche_du

    @property
    def heure_locale(self) -> bool:
        return self.systeme.upper().startswith(("FAT", "EXFAT"))


def lire_partitions(sortie: str, taille: int | None) -> list[tuple[int | None, Partition]]:
    """Partitions rendues par mmls, avec leur ligne. Sans table, l'image est un seul volume."""
    secteur = int(m[1]) if (m := SECTEUR.search(sortie)) else 512
    trouvees = [
        (numero, Partition(int(m[2]), int(m[4]), secteur, m[5].strip()))
        for numero, ligne in enumerate(sortie.splitlines())
        # « Meta » : la table elle-même. Des tirets : une zone libre.
        if (m := PARTITION.match(ligne)) and m[1] != "Meta" and not m[1].startswith("--")
    ]
    secteurs = None if taille is None else taille // 512
    return trouvees or [(None, Partition(0, secteurs, 512, "Image sans table de partitions"))]


def table_coupee(sortie: str, taille: int | None) -> bool:
    """Vrai si la table annonce une partition, même étendue, au-delà de la fin de l'image.

    mmls passe alors sans rien dire les partitions placées dans la partition étendue."""
    secteur = int(m[1]) if (m := SECTEUR.search(sortie)) else 512
    zones = (m for ligne in sortie.splitlines() if (m := PARTITION.match(ligne)))
    return taille is not None and any(
        (int(m[3]) + 1) * secteur > taille for m in zones if not m[1].startswith("--")
    )


def volume_coupe(fsstat: str) -> bool:
    """Un secteur d'écart est normal : FAT en compte un de plus que l'image."""
    etendue, presente = ETENDUE.search(fsstat), PRESENTE.search(fsstat)
    return bool(etendue and presente) and int(etendue[1]) - int(presente[1]) > 1


def taille_du_disque(copie: Path) -> int | None:
    """None pour une image E01 : elle est compressée, et sa taille n'est pas celle du disque."""
    with copie.open("rb") as f:
        return None if f.read(3) == b"EVF" else copie.stat().st_size


def _date(valeur: str) -> str | None:
    """Zéro veut dire « pas de date » pour The Sleuth Kit."""
    secondes = int(valeur) if valeur.isdecimal() else 0
    return datetime.fromtimestamp(secondes, UTC).isoformat() if 0 < secondes <= DATE_MAX else None


@dataclass(frozen=True)
class Ligne:
    numero: int
    chemin: str
    est_un_nom: bool
    suppression: str | None
    entree: str
    mode: str
    champs: list[str]


def decouper(numero: int, ligne: str) -> Ligne | None:
    """Une ligne de fls : MD5|chemin|entrée|mode|uid|gid|taille|accès|modif.|changement|création.

    Le chemin vient de la preuve et peut contenir « | » : les autres champs se comptent de la fin.
    """
    debut, *champs = ligne.rstrip("\n").rsplit("|", 9)
    if len(champs) != 9 or "|" not in debut:
        return None
    chemin = debut.split("|", 1)[1]
    entree, mode, *reste = champs
    suppression = m[1] if (m := SUFFIXE.search(chemin)) else None
    chemin = SUFFIXE.sub("", chemin, count=1)
    numeros = entree.split("-")
    est_un_nom = len(numeros) == 3 and numeros[1] == ATTRIBUT_NOM and chemin.endswith(NOM_NTFS)
    return Ligne(
        numero, chemin.removesuffix(NOM_NTFS) if est_un_nom else chemin, est_un_nom, suppression,
        entree, mode, reste,
    )  # fmt: skip


def _constat(volume: Volume, ligne: Ligne, nom: Ligne | None) -> dict:
    uid, gid, taille, *dates = ligne.champs
    acces, modification, changement, creation = map(_date, dates)
    genre = ligne.mode[:1] if ligne.mode[:1] != "-" else ligne.mode[2:3]
    donnees = {
        "chemin": ligne.chemin[:CHEMIN_MAX],
        "nature": NATURES.get(genre, "autre"),
        "efface": ligne.suppression is not None,
        # L'entrée d'un fichier effacé a resservi : taille et dates sont celles d'un autre fichier.
        "entree_reutilisee": ligne.suppression == "deleted-realloc",
        "octets": int(taille) if taille.isdecimal() else None,
        "cree_le": creation, "modifie_le": modification, "lu_le": acces, "change_le": changement,
        "nom_cree_le": _date(nom.champs[6]) if nom else None,
        "nom_modifie_le": _date(nom.champs[4]) if nom else None,
        "heure_locale": volume.heure_locale,
        "partition": volume.partition.debut, "entree": ligne.entree, "droits": ligne.mode,
        "uid": uid, "gid": gid,
    }  # fmt: skip
    if volume.cliche_du:
        donnees["cliche_du"] = volume.cliche_du
    fichier = f"bruts/{volume.liste}"
    # Un nom sans contenu lisible est sa propre ligne.
    lignes = sorted({x.numero for x in (nom, ligne) if x})
    return {
        "type": "fichier_disque",
        "date": creation or modification,
        "type_date": "creation" if creation else "modification" if modification else None,
        "sources": [{"fichier": fichier, "ligne": n} for n in lignes],
        "donnees": donnees,
    }


def lire_fichiers(bruts: Path, volume: Volume) -> Iterator[dict]:
    """Un constat par fichier. Sous NTFS, la ligne du nom précède celle du fichier : elle s'y joint.

    Les éléments virtuels (type « v »), ajoutés par The Sleuth Kit, ne sont pas sur le disque.
    """
    nom = None
    chemin = bruts / volume.liste
    with chemin.open(encoding="utf-8", errors="replace", newline="\n") as f:
        for numero, texte in enumerate(f):
            ligne = decouper(numero, texte)
            if ligne is None or ligne.mode[:1].lower() == "v":
                continue
            suite = (
                nom
                and not ligne.est_un_nom
                and nom.chemin == ligne.chemin
                and nom.entree.split("-")[0] == ligne.entree.split("-")[0]
            )
            if nom and not suite:
                yield _constat(volume, nom, nom)
            if not ligne.est_un_nom:
                yield _constat(volume, ligne, nom if suite else None)
            nom = ligne if ligne.est_un_nom else None
    if nom:
        yield _constat(volume, nom, nom)


def lire_modifications(bruts: Path, volume: Volume) -> Iterator[dict]:
    """Second constat daté pour la chronologie, quand un fichier a changé après sa création."""
    if volume.cliche_du:
        return
    for constat in lire_fichiers(bruts, volume):
        d = constat["donnees"]
        if constat["type_date"] == "creation" and d["modifie_le"] not in (None, d["cree_le"]):
            gardees = ("chemin", "nature", "efface", "entree_reutilisee", "octets", "heure_locale")
            yield constat | {
                "type": "modification_fichier", "date": d["modifie_le"],
                "type_date": "modification", "donnees": {nom: d[nom] for nom in gardees},
            }  # fmt: skip


def lire_changements(bruts: Path, volume: Volume) -> Iterator[dict]:
    """Créations, renommages et effacements notés par NTFS, avec le chemin actuel du dossier."""
    if volume.changements_complets is None:
        return
    # La racine n'est pas dans la liste de fls.
    dossiers = {"5": "/"}
    for constat in lire_fichiers(bruts, volume):
        d = constat["donnees"]
        if d["nature"] == "dossier" and not d["efface"]:
            dossiers[d["entree"].split("-")[0]] = d["chemin"]
    nom = f"changements-{volume.partition.debut}.txt"
    yield from changements.constats(bruts / nom, f"bruts/{nom}", dossiers, volume.partition.debut)


def partager(par_nom: Counter, place: int) -> dict:
    """Nombre de changements à garder par nom, les noms les plus rares d'abord et en entier.

    Windows réécrit sans cesse les mêmes fichiers : sur un serveur, un seul revenait 600 000 fois.
    """
    parts = {}
    for rang, (nom, nombre) in enumerate(reversed(par_nom.most_common())):
        parts[nom] = min(nombre, place // (len(par_nom) - rang))
        place -= parts[nom]
    return parts


def _changements(bruts: Path, volumes: list[Volume]) -> Iterator[tuple[tuple[int, str], dict]]:
    for v in volumes:
        for constat in lire_changements(bruts, v):
            yield (v.partition.debut, constat["donnees"]["nom"]), constat


def garder_changements(
    bruts: Path, volumes: list[Volume], par_nom: Counter, parts: dict
) -> Iterator[dict]:
    """Pour un nom trop fréquent, les changements les plus récents."""
    a_passer = {nom: nombre - parts[nom] for nom, nombre in par_nom.items() if nombre > parts[nom]}
    for nom, constat in _changements(bruts, volumes):
        if a_passer.get(nom):
            a_passer[nom] -= 1
        else:
            yield constat


@dataclass(frozen=True)
class Empreintes:
    """Par partition et entrée : la ligne de la sortie brute et l'empreinte du programme."""

    lues: dict[tuple[int, str], tuple[int, str]] = field(default_factory=dict)
    illisibles: int = 0
    # Laissés de côté : trop nombreux, ou plus assez de temps.
    restants: int = 0

    def joindre(self, constats: Iterator[dict]) -> Iterator[dict]:
        for constat in constats:
            d = constat["donnees"]
            if trouvee := self.lues.get((d["partition"], d["entree"])):
                numero, d["sha256"] = trouvee
                source = {"fichier": f"bruts/{empreintes.SORTIE}", "ligne": numero}
                constat["sources"].append(source)
            yield constat


def naissance(bruts: Path, volume: Volume | None) -> str | None:
    """La date du formatage : celle de $MFT sous NTFS, celle du nom du volume sous FAT."""
    if volume is None:
        return None
    if volume.gravures:
        return volume.gravures["premier"]
    for c in lire_fichiers(bruts, volume):
        d = c["donnees"]
        if d["chemin"] == "/$MFT" and not d["efface"]:
            return d["cree_le"]
        if d["chemin"].endswith("(Volume Label Entry)") and d["chemin"].count("/") == 1:
            return d["modifie_le"]
    return None


def effaces_avant(bruts: Path, volume: Volume | None, forme_le: str | None) -> int | None:
    """Sur une clé ou une carte FAT, les fichiers effacés qui sont plus vieux que son formatage.

    Windows date le nom du volume quand il formate, mais aussi quand quelqu'un change ce nom. Un
    formatage vide la racine : les vieux fichiers n'ont plus de dossier (`$OrphanFiles`). Si un seul
    fichier plus vieux est encore là, ou effacé à sa place, le volume n'a pas été formaté."""
    if volume is None or not volume.heure_locale or volume.cliche_du or not forme_le:
        return None
    effaces = 0
    for c in lire_fichiers(bruts, volume):
        d = c["donnees"]
        # Toutes ces dates sont écrites par ce moteur, au même format et au même fuseau.
        if d["cree_le"] and d["cree_le"] < forme_le and not d["entree_reutilisee"]:
            if not d["efface"] or not d["chemin"].startswith("/$OrphanFiles/"):
                return 0
            effaces += d["nature"] == "fichier"
    return effaces


def lecteur(
    dossier: Path, copie: Path, entree: str, debut: int, secteur: int
) -> tuple[Path, list[str]]:
    """La commande qui sort le contenu d'une entrée, selon ce qui l'a listée."""
    if entree.startswith(udf.PREFIXE):
        return Path(sys.executable), ["-m", udf.__name__, str(copie), str(debut * secteur), entree]
    if entree.startswith("cliche"):
        return Path(sys.executable), [
            "-m", cliches.__name__, str(copie), str(debut * secteur), entree,
        ]  # fmt: skip
    return dossier / "icat", ["-o", str(debut), "-b", str(secteur), str(copie), entree]


def _partition(
    numero: int | None,
    p: Partition,
    volume: Volume | None,
    forme_le: str | None,
    avant: int | None,
) -> dict:
    source = (
        {"fichier": "bruts/partitions.txt", "ligne": numero}
        if numero is not None
        else {"fichier": f"bruts/volume-{p.debut}.txt", "ligne": 0}
    )
    # Sur un volume FAT, cette date peut n'être que celle d'un changement de nom.
    date = None if avant == 0 else forme_le
    return {
        "type": "partition", "date": date, "type_date": "formatage" if date else None,
        "sources": [source],
        "donnees": {
            "debut": p.debut, "secteurs": p.secteurs, 
            "octets": None if p.secteurs is None else p.secteurs * p.secteur,
            "description": p.description, "systeme": volume.systeme if volume else None,
            "nom": volume.nom if volume else None,
            "lue_en_entier": volume.complet if volume else None,
            "formate_le": forme_le, "effaces_avant_formatage": avant,
            "heure_locale": volume.heure_locale if volume else None,
            "gravures": volume.gravures["nombre"] if volume and volume.gravures else None,
            "derniere_gravure": (
                volume.gravures["dernier"] if volume and volume.gravures else None
            ),
        },
    }  # fmt: skip


@dataclass(frozen=True)
class SleuthKit:
    dossier: Path = Path("/usr/local/bin")

    def _version(self) -> str:
        sortie = subprocess.run(  # noqa: S603
            [self.dossier / "fls", "-V"], capture_output=True, text=True, timeout=30, check=True
        )
        return sortie.stdout.split()[-1]

    def _lancer(self, sortie: str, outil: str, arguments: list[str], bruts: Path) -> dict:
        execution = lancer(sortie, self.dossier / outil, arguments, bruts)
        (bruts / f"{sortie}.json").rename(bruts / f"{sortie}.{'body' if outil == 'fls' else 'txt'}")
        return execution

    def _ouvrir(self, copie: Path, bruts: Path, p: Partition) -> tuple[list[dict], Volume | None]:
        """Reconnaît le système de fichiers d'une partition, puis liste ses fichiers."""
        place = ["-o", str(p.debut), "-b", str(p.secteur)]
        executions = [self._lancer(f"volume-{p.debut}", "fsstat", [*place, str(copie)], bruts)]
        texte = (bruts / f"volume-{p.debut}.txt").read_text(encoding="utf-8", errors="replace")
        systeme = SYSTEME.search(texte)
        if executions[0]["code"] != 0 or not systeme:
            return executions, None
        # -r : tous les dossiers. -m / : chemins complets, avec les quatre dates.
        executions.append(self._lancer(p.nom, "fls", ["-r", "-m", "/", *place, str(copie)], bruts))
        nom = VOLUME.search(texte)
        return executions, Volume(
            p, systeme[1], nom[1] if nom else None, executions[1]["code"] == 0,
            volume_coupe(texte), liste=f"{p.nom}.body",
        )  # fmt: skip

    def _ouvrir_udf(self, copie: Path, bruts: Path, p: Partition) -> Volume | None:
        """Un CD, un DVD ou un Blu-ray au format UDF, que The Sleuth Kit ne reconnaît pas."""
        try:
            with ouvrir(copie, p.debut * p.secteur) as f:
                volume = udf.Volume(f)
                histoire = udf.lister(volume, bruts / f"{p.nom}.body")
        except (udf.PasUdf, OSError, struct.error, IndexError):
            return None
        etiquette = bruts / f"volume-{p.debut}.txt"
        etiquette.write_text(json.dumps(histoire) + "\n", encoding="utf-8")
        dates = {k: histoire[k] and _date(str(histoire[k])) for k in ("premier", "dernier")}
        return Volume(
            p, "UDF", histoire["nom"], True, False, liste=f"{p.nom}.body",
            gravures={"nombre": histoire["etats"], **dates} if volume.reinscrit else None,
        )  # fmt: skip

    def _lire_cliches(self, copie: Path, bruts: Path, volume: Volume) -> list[Volume]:
        """Les fichiers que Windows a gardés dans ses clichés, et qui ont changé ou disparu."""
        if not volume.ntfs:
            return []
        actuels: dict[int, set] = {}
        presents = set()
        for c in lire_fichiers(bruts, volume):
            d, entree = c["donnees"], c["donnees"]["entree"].split("-")
            if not d["efface"]:
                presents.add(d["chemin"].lower())
            if not d["efface"] and entree[1:2] == ["128"]:
                date = d["modifie_le"]
                secondes = int(datetime.fromisoformat(date).timestamp()) if date else 0
                actuels.setdefault(int(entree[0]), set()).add((d["octets"], secondes))
        p = volume.partition
        nom = f"cliche-{p.debut}"
        return [
            replace(
                volume, cliche_du=c.date, liste=f"{nom}-{c.numero}.body", complet=c.entier,
                changements_complets=None,
            )
            for c in cliches.lister(copie, p.debut * p.secteur, actuels, presents, bruts, nom)
            if c.fichiers
        ]  # fmt: skip

    def _lire_journal(
        self, copie: Path, bruts: Path, volume: Volume, executions: list[dict]
    ) -> Volume:
        """Sort le journal des changements du volume, s'il en garde un, et le transcrit."""
        fichiers = (c["donnees"] for c in lire_fichiers(bruts, volume) if volume.ntfs)
        journal = next(
            (d for d in fichiers if d["chemin"] == changements.JOURNAL and not d["efface"]), None
        )
        if not journal:
            return volume
        p = volume.partition
        nom = f"changements-{p.debut}"
        arguments = [
            f"--fsize={CHANGEMENTS_OCTETS_MAX}", str(self.dossier / "icat"),
            # -h : sans les zones déjà libérées par Windows, qui peuvent faire des gigaoctets.
            "-h", "-o", str(p.debut), "-b", str(p.secteur), str(copie), journal["entree"],
        ]  # fmt: skip
        executions.append(lancer(nom, Path("/usr/bin/prlimit"), arguments, bruts))
        brut = (bruts / f"{nom}.json").rename(bruts / f"{nom}.bin")
        entier = changements.transcrire(brut, bruts / f"{nom}.txt")
        return replace(volume, changements_complets=executions[-1]["code"] == 0 and entier)

    def _extraire(
        self, copie: Path, bruts: Path, volumes: list[Volume], executions: list[dict]
    ) -> tuple[list[Extraction], traces.Traces, registre.Registre, documents.Extraction]:
        """Sort les journaux de Windows, les tâches, l'historique web et le registre des volumes
        NTFS, et les journaux de serveurs web de tous les volumes."""
        travail = bruts.parent / "travail"
        secteurs = {v.partition.debut: v.partition.secteur for v in volumes}

        def copier(entree: str, debut: int, cible: Path) -> bool:
            programme, arguments = lecteur(self.dossier, copie, entree, debut, secteurs[debut])
            execution = lancer(f"entree-{entree}", programme, arguments, travail)
            executions.append(execution)
            (travail / f"entree-{entree}.json").replace(cible)
            return execution["code"] == 0 and cible.stat().st_size > 0

        def actuels(tous: bool = False) -> Iterator[dict]:
            return chain.from_iterable(
                lire_fichiers(bruts, v) for v in volumes if v.ntfs or tous and not v.cliche_du
            )

        return (
            [
                extraire(genre, actuels(genre.type == "journal_web"), copier, bruts, travail)
                for genre in GENRES
            ],
            traces.lire(actuels(), copier, bruts, travail),
            registre.lire(actuels(), copier, bruts, travail),
            documents.extraire(
                lambda: chain.from_iterable(lire_fichiers(bruts, v) for v in volumes),
                copier, bruts, travail,
            ),
        )  # fmt: skip

    def _identifier(
        self, copie: Path, bruts: Path, volumes: list[Volume], executions: list[dict]
    ) -> Empreintes:
        # Les autres ne se lisent pas avec icat.
        lisibles = (v for v in volumes if not v.cliche_du and v.systeme != "UDF")
        fichiers = chain.from_iterable(lire_fichiers(bruts, v) for v in lisibles)
        choisis = empreintes.choisir(c["donnees"] for c in fichiers)
        if not choisis:
            return Empreintes()
        liste = bruts.parent / "travail" / "programmes.json"
        liste.parent.mkdir(exist_ok=True)
        secteurs = {v.partition.debut: v.partition.secteur for v in volumes}
        a_lire = choisis[: empreintes.FICHIERS_MAX]
        liste.write_text(json.dumps({"secteurs": secteurs, "fichiers": a_lire}), encoding="utf-8")
        executions.append(self._lancer_python(empreintes.__name__, copie, liste, bruts))
        lignes = list(empreintes.lire_sortie(bruts / empreintes.SORTIE))
        lues = {
            (d["partition"], d["entree"]): (numero, d["sha256"])
            for numero, d in lignes if d["sha256"]
        }  # fmt: skip
        illisibles = sum(d["motif"] == "illisible" for _, d in lignes)
        return Empreintes(lues, illisibles, len(choisis) - illisibles - len(lues))

    def _lancer_python(self, module: str, copie: Path, liste: Path, bruts: Path) -> dict:
        arguments = ["-m", module, str(self.dossier / "icat"), str(copie), str(liste)]
        execution = lancer("empreintes", Path(sys.executable), arguments, bruts)
        (bruts / "empreintes.json").rename(bruts / empreintes.SORTIE)
        if execution["code"] != 0:
            raise RuntimeError("Le calcul des empreintes a échoué.")
        return execution

    def analyser(self, copie: Path, bruts: Path) -> Bilan:
        copie = preparer(copie, bruts.parent / "travail")
        executions = [self._lancer("partitions", "mmls", [str(copie)], bruts)]
        sortie = (bruts / "partitions.txt").read_text(encoding="utf-8", errors="replace")
        taille = taille_du_disque(copie)
        partitions = lire_partitions(sortie, taille)
        volumes: list[Volume] = []
        inconnues, constats, formates = [], [], []
        for numero, p in partitions[:PARTITIONS_MAX]:
            faites, volume = self._ouvrir(copie, bruts, p)
            executions += faites
            volume = volume or self._ouvrir_udf(copie, bruts, p)
            forme_le = naissance(bruts, volume)
            avant = effaces_avant(bruts, volume, forme_le)
            constats.append(_partition(numero, p, volume, forme_le, avant))
            if avant:
                formates.append((forme_le, avant))
            if volume:
                volumes.append(self._lire_journal(copie, bruts, volume, executions))
                volumes += self._lire_cliches(copie, bruts, volume)
            elif not SANS_FICHIERS.search(p.description):
                inconnues.append(p)
        if not volumes:
            raise Echec(
                "Aucun système de fichiers reconnu. Il faut une image de disque : brute, E01, ISO,"
                " ou celle d'une machine virtuelle (VMDK, VHD, VHDX, VDI, QCOW2)."
                " Un disque chiffré ou une image coupée ne se lit pas ici. Une image en plusieurs"
                " morceaux (.E01, .E02… ou .001, .002…) se dépose dans une seule archive .zip."
            )
        nombre = sum(1 for v in volumes for _ in lire_fichiers(bruts, v))
        modifies = sum(1 for v in volumes for _ in lire_modifications(bruts, v))
        effaces = sum(c["donnees"]["efface"] for v in volumes for c in lire_fichiers(bruts, v))
        (journaux, web), lues, ruches, sortis = self._extraire(copie, bruts, volumes, executions)
        identifies = self._identifier(copie, bruts, volumes, executions)
        par_nom = Counter(nom for nom, _ in _changements(bruts, volumes))
        changes = par_nom.total()
        constats += [*journaux.constats, *web.constats, *lues.constats, *ruches.constats]
        constats += sortis.constats
        fixes = len(constats) + nombre
        reste = max(CONSTATS_MAX - fixes, 0)
        parts = partager(par_nom, max(reste - modifies, reste // 2))
        gardes = sum(parts.values())
        total = fixes + modifies + gardes
        suite = chain(
            constats,
            identifies.joindre(chain.from_iterable(lire_fichiers(bruts, v) for v in volumes)),
            garder_changements(bruts, volumes, par_nom, parts),
            chain.from_iterable(lire_modifications(bruts, v) for v in volumes),
        )
        coupee = table_coupee(sortie, taille) or any(v.coupe for v in volumes)
        entier = (
            not (inconnues or coupee or journaux.manquants or web.manquants or lues.illisibles)
            and not (ruches.illisibles or ruches.en_retard or identifies.restants)
            and not sortis.sans_place
            and all(v.complet and v.changements_complets is not False for v in volumes)
            and len(partitions) <= PARTITIONS_MAX
            and total <= CONSTATS_MAX
        )
        return Bilan(
            "terminee" if entier else "partielle",
            _message(
                nombre, effaces, changes, gardes, total, volumes, inconnues, len(partitions),
                coupee, journaux, web, lues, ruches, identifies, sortis, formates,
            ),
            islice(suite, CONSTATS_MAX),
            {
                "outil": "The Sleuth Kit", "version": self._version(),
                "moteur": version("moteur-sleuthkit"), "commandes": executions,
                "partitions": len(partitions), "volumes_lus": len(volumes), "fichiers": nombre,
                "changements": changes,
                "journaux_extraits": len(journaux.constats),
                "traces_illisibles": lues.illisibles[:100],
                "programmes_identifies": len(identifies.lues),
                "programmes_illisibles": identifies.illisibles,
                "ruches": ruches.ruches[:100],
                "ruches_illisibles": ruches.illisibles[:100],
                "ruches_en_retard": ruches.en_retard[:100],
                "documents_extraits": len(sortis.constats),
                "archive_des_documents": (
                    f"bruts/{documents.ARCHIVE}" if sortis.constats else None
                ),
                "archive_des_traces": f"bruts/{traces.ARCHIVE}" if lues.constats else None,
                "journaux_web_extraits": len(web.constats),
                "archive_des_journaux": (
                    f"bruts/{GENRES[0].archive}" if journaux.constats else None
                ),
                "archive_des_journaux_web": f"bruts/{GENRES[1].archive}" if web.constats else None,
            },
        )  # fmt: skip


def _message(
    nombre: int, effaces: int, changes: int, gardes: int, total: int, volumes: list[Volume],
    inconnues: list[Partition], partitions: int,
    coupee: bool, journaux: Extraction, web: Extraction, lues: traces.Traces,
    ruches: registre.Registre, identifies: Empreintes, sortis: documents.Extraction,
    formates: list[tuple[str, int]],
) -> str:  # fmt: skip
    gardes_par_windows = [v for v in volumes if v.cliche_du]
    volumes = [v for v in volumes if not v.cliche_du]
    phrases = [f"Volumes lus : {len(volumes)}. Éléments : {nombre}, dont {effaces} effacés."]
    for v in volumes:
        if v.gravures and v.gravures["nombre"] > 1:
            phrases.append(
                f"Ce disque gravé garde {v.gravures['nombre']} états successifs : les fichiers"
                " retirés d'un état à l'autre sont rendus comme effacés, avec leur contenu."
            )
    for forme_le, avant in formates:
        quand = f"{datetime.fromisoformat(forme_le):%d/%m/%Y à %H:%M}"
        phrases.append(
            f"Le support semble avoir été formaté le {quand}, à l'heure de l'ordinateur : les"
            f" fichiers plus vieux ({avant}) sont tous effacés."
        )
    if gardes_par_windows:
        phrases.append(
            f"Clichés de Windows lus : {len(gardes_par_windows)}. Ils gardent d'anciennes versions"
            " ou des fichiers disparus depuis."
        )
    if sortis.constats:
        phrases.append(
            f"Courriels, documents et traces sortis de l'image : {len(sortis.constats)}."
        )
    if sortis.restants:
        phrases.append(f"Laissés de côté, trop gros ou trop nombreux : {sortis.restants}.")
    if sortis.sans_place:
        phrases.append(
            f"Courriels et documents laissés de côté, faute de place sur le serveur :"
            f" {sortis.sans_place}. Libérez de la place, puis relancez l'analyse."
        )
    if changes:
        phrases.append(f"Créations, renommages et effacements notés par Windows : {changes}.")
    if gardes < changes:
        phrases.append(
            f"{gardes} sont ici : pour les noms qui reviennent sans cesse, les plus récents."
        )
    if journaux.constats:
        phrases.append(f"Journaux Windows extraits : {len(journaux.constats)}.")
    if journaux.manquants:
        phrases.append(f"Journaux Windows illisibles ou trop gros : {journaux.manquants}.")
    if web.constats:
        phrases.append(f"Journaux de serveurs web extraits : {len(web.constats)}.")
    if web.manquants:
        phrases.append(f"Journaux de serveurs web illisibles ou trop gros : {web.manquants}.")
    if lues.taches or lues.historiques:
        phrases.append(
            f"Tâches planifiées lues : {lues.taches}. Historiques web lus : {lues.historiques}."
        )
    if lues.illisibles:
        noms = ", ".join(c.rpartition("/")[2][-100:] for c in lues.illisibles[:3])
        phrases.append(
            f"Tâches ou historiques illisibles ou lus en partie : {len(lues.illisibles)} ({noms})."
        )
    if ruches.ruches:
        phrases.append(f"Fichiers du registre lus : {len(ruches.ruches)}.")
    for chemins, defaut in (
        (ruches.illisibles, "illisibles ou lus en partie"),
        (ruches.en_retard, "sans leurs derniers changements"),
    ):
        if chemins:
            noms = ", ".join(c.rpartition("/")[2][-100:] for c in chemins[:3])
            phrases.append(f"Fichiers du registre {defaut} : {len(chemins)} ({noms}).")
    if identifies.lues:
        phrases.append(f"Programmes identifiés par leur empreinte : {len(identifies.lues)}.")
    if identifies.illisibles:
        phrases.append(f"Programmes au contenu illisible ou compressé : {identifies.illisibles}.")
    if identifies.restants:
        phrases.append(f"Programmes non lus, faute de temps : {identifies.restants}.")
    if coupee:
        phrases.append(
            "L'image s'arrête avant la fin du disque : des partitions ou des fichiers peuvent"
            " manquer."
        )
    if inconnues:
        noms = ", ".join(p.description for p in inconnues[:5])
        phrases.append(f"Partitions illisibles, peut-être chiffrées : {len(inconnues)} ({noms}).")
    if abimes := sum(not v.complet for v in volumes):
        phrases.append(f"Volumes abîmés, lus en partie : {abimes}. Des fichiers peuvent manquer.")
    if any(v.changements_complets is False for v in volumes):
        phrases.append("Le journal des changements de Windows est vide, abîmé ou lu en partie.")
    if partitions > PARTITIONS_MAX:
        phrases.append(f"Seules {PARTITIONS_MAX} partitions sur {partitions} ont été lues.")
    if total > CONSTATS_MAX:
        phrases.append(f"Seuls {CONSTATS_MAX} constats sont ici ; le reste est dans les bruts.")
    if any(v.heure_locale for v in volumes):
        phrases.append(
            "Un volume FAT garde l'heure de l'ordinateur sans son fuseau : ses dates ne sont pas"
            " en UTC."
        )
    return " ".join(phrases)[:2000]


def principal() -> None:
    servir(SleuthKit().analyser)
