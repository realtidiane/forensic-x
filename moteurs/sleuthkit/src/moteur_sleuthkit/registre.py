"""Lit dans l'image le registre de Windows : ce qui démarre seul, ce qui a été lancé, les comptes.

Aucune ruche n'est gardée : celle des comptes contient des empreintes de mots de passe. Chaque clé
lue est transcrite dans `bruts/registre.txt`, une par ligne, sans ces empreintes."""

import codecs
import hashlib
import json
import re
import shutil
import struct
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

import pyregf

from . import dossiers
from .journaux import BLOC, RESERVE, Copier
from .traces import EPOQUE_UNIX, EPOQUE_WINDOWS, Illisible, _couper, _date, _presents, ecrivable

TRANSCRIPTION = "registre.txt"
RUCHE = re.compile(
    r"/Windows/System32/config/(?P<nom>SOFTWARE|SYSTEM|SAM)"
    r"|/Windows/AppCompat/Programs/(?P<amcache>Amcache\.hve)"
    r"|/(?:Users|Documents and Settings|Windows/ServiceProfiles)/(?P<compte>[^/]+)/NTUSER\.DAT"
    r"|/(?:Users|Documents and Settings)/(?P<classe>[^/]+)/(?:AppData/Local|Local Settings"
    r"/Application Data)/Microsoft/Windows/UsrClass\.dat",
    re.IGNORECASE,
)
# La première donne le nom des comptes, dont les suivantes ne connaissent que le numéro.
ORDRE = ("SOFTWARE", "SAM", "SYSTEM", "AMCACHE", "COMPTE", "CLASSE")
SUITES = (".LOG1", ".LOG2")
RUCHES_MAX = 500
OCTETS_MAX = 1024**3
# Lus en mémoire. Ceux de Windows tiennent en quelques dizaines de mégaoctets.
JOURNAL_OCTETS_MAX = 256 * 1024**2
CLES_MAX = 100_000
DOSSIERS_PROFONDEUR_MAX = 50
COMPTES_OUTLOOK = "9375CFF0413111d3B88A00104B2A6676"
ENTETE = 4096
SECTEUR = 512
GRAINE = 0x82EF4D887A4E55C5
M32 = 0xFFFFFFFF
DEMARRAGES = {
    0: "avec Windows (noyau)", 1: "avec Windows (système)", 2: "automatique", 3: "à la demande",
    4: "désactivé",
}  # fmt: skip
WINDOWS_SEUL = re.compile(
    r'"?(\\SystemRoot\\|%SystemRoot%\\|%windir%\\|\\\?\?\\C:\\Windows\\|C:\\Windows\\)?'
    r"(System32|SysWOW64|servicing|Microsoft\.NET)\\",
    re.IGNORECASE,
)
DOSSIERS_CONNUS = {
    "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": r"C:\Windows\System32",
    "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": r"C:\Windows\SysWOW64",
    "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": r"C:\Windows",
    "{6D809377-6AF0-444B-8957-A3773F02200E}": r"C:\Program Files",
    "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": r"C:\Program Files (x86)",
}
# De la preuve d'un lancement à la simple présence d'un programme.
PREUVES = ("UserAssist", "BAM", "Amcache", "ShimCache")
COURANTE = r"Microsoft\Windows\CurrentVersion"
Lu = tuple[str, str | None, str | None, dict, list[int]]


@dataclass
class Registre:
    constats: list[dict] = field(default_factory=list)
    ruches: list[dict] = field(default_factory=list)
    illisibles: list[str] = field(default_factory=list)
    # Windows n'avait pas fini d'y écrire, et ses journaux ne suffisent pas à les compléter.
    en_retard: list[str] = field(default_factory=list)


# --- Derniers changements, encore dans les journaux de la ruche


def marvin32(donnees: bytes, graine: int = GRAINE) -> int:
    """Le contrôle que Windows met sur chaque écriture de ces journaux."""

    def meler(a: int, b: int) -> tuple[int, int]:
        b ^= a
        a = ((a << 20 | a >> 12) + b) & M32
        b = (b << 9 | b >> 23) & M32 ^ a
        a = ((a << 27 | a >> 5) + b) & M32
        return a, (b << 19 | b >> 13) & M32

    a, b = graine & M32, graine >> 32
    entiers = len(donnees) // 4 * 4
    fin = int.from_bytes(donnees[entiers:] + b"\x80", "little")
    for (mot,) in struct.iter_unpack("<I", donnees[:entiers]):
        a, b = meler((a + mot) & M32, b)
    a, b = meler((a + fin) & M32, b)
    a, b = meler(a, b)
    return b << 32 | a


def _ecritures(journal: bytes) -> dict[int, tuple[int, int, int]]:
    """Place, longueur et nombre de pages de chaque écriture, par numéro."""
    trouvees, place, precedent = {}, SECTEUR, None
    while journal[place : place + 4] == b"HvLE" and place + 40 <= len(journal):
        longueur, _, numero, _, pages = struct.unpack_from("<5I", journal, place + 4)
        # Les écritures d'un tour précédent du journal restent derrière les nouvelles.
        if (
            longueur < 40 + 8 * pages or longueur % SECTEUR or place + longueur > len(journal)
            or (precedent is not None and numero != precedent + 1)
        ):  # fmt: skip
            break
        trouvees[numero] = (place, longueur, pages)
        place, precedent = place + longueur, numero
    return trouvees


def _somme(entete: bytes) -> int:
    somme = 0
    for (mot,) in struct.iter_unpack("<I", entete[:508]):
        somme ^= mot
    return {0: 1, M32: M32 - 1}.get(somme, somme)


def completer(ruche: Path, journaux: Iterable[Path]) -> bool:
    """Reporte dans la copie d'une ruche ce que Windows n'y avait pas encore écrit.

    Vrai si la ruche est à jour, faux s'il lui manque des changements."""
    with ruche.open("r+b") as f:
        entete = bytearray(f.read(SECTEUR))
        if len(entete) < SECTEUR or entete[:4] != b"regf":
            raise Illisible
        premier, second = struct.unpack_from("<2I", entete, 4)
        intacte = struct.unpack_from("<I", entete, 508)[0] == _somme(entete)
        if intacte and premier == second:
            return True
        toutes = {}
        for journal in journaux:
            contenu = journal.read_bytes()
            toutes |= {n: (contenu, *e) for n, e in _ecritures(contenu).items() if n >= second}
        dernier = None
        for numero in sorted(toutes):
            contenu, place, longueur, pages = toutes[numero]
            ecriture = contenu[place : place + longueur]
            attendues = struct.unpack_from("<2Q", ecriture, 24)
            if (
                (dernier is not None and numero != dernier + 1)
                or marvin32(ecriture[:32]) != attendues[1]
                or marvin32(ecriture[40:]) != attendues[0]
            ):
                break
            lu = 40 + 8 * pages
            for debut, taille in struct.iter_unpack("<2I", ecriture[40:lu]):
                if lu + taille > longueur or debut + taille > OCTETS_MAX:
                    raise Illisible
                f.seek(ENTETE + debut)
                f.write(ecriture[lu : lu + taille])
                lu += taille
            dernier = numero
            entete[40:44] = ecriture[16:20]
        if dernier is None:
            return False
        struct.pack_into("<2I", entete, 4, dernier, dernier)
        struct.pack_into("<I", entete, 508, _somme(entete))
        f.seek(0)
        f.write(entete)
    return True


# --- Lecture d'une ruche


def _filetime(octets: bytes | None, place: int = 0) -> str | None:
    if not octets or len(octets) < place + 8:
        return None
    return _date(EPOQUE_WINDOWS, struct.unpack_from("<Q", octets, place)[0] // 10)


class Ruche:
    """Une ruche ouverte. Chaque clé lue laisse une ligne dans la transcription."""

    def __init__(self, fichier: Path, chemin: str, transcription: TextIO, ligne: int) -> None:
        self.chemin, self.ligne = chemin, ligne
        self._transcription, self._lignes = transcription, {}
        self._ruche = pyregf.file()
        self._ruche.open(str(fichier))
        self._racine = self._ruche.get_root_key()

    def fermer(self) -> None:
        self._ruche.close()

    def cle(self, chemin: str) -> "Cle | None":
        trouvee = self._racine
        for partie in chemin.split("\\"):
            trouvee = trouvee.get_sub_key_by_name(partie) if trouvee else None
        return Cle(self, chemin, trouvee) if trouvee else None

    def cles(self, chemin: str) -> Iterator["Cle"]:
        mere = self.cle(chemin)
        yield from mere.filles() if mere else ()

    def noter(self, cle: "Cle") -> int:
        if cle.chemin not in self._lignes:
            if self.ligne >= CLES_MAX:
                raise Illisible
            valeurs = {n: cle.montrer(n) for n in cle.noms()}
            texte = {"ruche": self.chemin, "cle": cle.chemin, "ecrite_le": cle.date} | {
                "valeurs": valeurs
            }
            self._transcription.write(json.dumps(texte, ensure_ascii=False) + "\n")
            self._lignes[cle.chemin] = self.ligne
            self.ligne += 1
        return self._lignes[cle.chemin]


class Cle:
    def __init__(self, ruche: Ruche, chemin: str, cle: pyregf.key) -> None:
        self.ruche, self.chemin, self._cle = ruche, chemin, cle
        self.nom = chemin.rpartition("\\")[2]
        self._valeurs = {
            ecrivable(v.name or ""): v
            for v in (cle.get_value(i) for i in range(cle.number_of_values))
        }

    @property
    def date(self) -> str | None:
        return _date(EPOQUE_WINDOWS, self._cle.get_last_written_time_as_integer() // 10)

    @property
    def ligne(self) -> int:
        return self.ruche.noter(self)

    def noms(self) -> list[str]:
        return list(self._valeurs)

    def filles(self) -> Iterator["Cle"]:
        for i in range(self._cle.number_of_sub_keys):
            fille = self._cle.get_sub_key(i)
            yield Cle(self.ruche, f"{self.chemin}\\{ecrivable(fille.name or '')}", fille)

    def fille(self, nom: str) -> "Cle | None":
        trouvee = self._cle
        for partie in nom.split("\\"):
            trouvee = trouvee.get_sub_key_by_name(partie) if trouvee else None
        return Cle(self.ruche, f"{self.chemin}\\{nom}", trouvee) if trouvee else None

    def _valeur(self, nom: str) -> pyregf.value | None:
        return self._valeurs.get(nom) or next(
            (v for n, v in self._valeurs.items() if n.lower() == nom.lower()), None
        )

    def octets(self, nom: str) -> bytes | None:
        v = self._valeur(nom)
        return v.get_data() if v else None

    def genre(self, nom: str) -> int | None:
        v = self._valeur(nom)
        return v.type if v else None

    def texte(self, nom: str) -> str | None:
        """Le texte d'une valeur ; les textes d'une liste, un par ligne."""
        octets = self.octets(nom)
        if octets is None or self.genre(nom) not in (1, 2, 7):
            return None
        texte = octets[: len(octets) // 2 * 2].decode("utf-16-le", errors="replace")
        # Un texte simple s'arrête à son premier zéro : la suite est un reste.
        return _couper(
            "\n".join(filter(None, texte.split("\0")))
            if self.genre(nom) == 7
            else texte.split("\0")[0]
        )

    def nombre(self, nom: str) -> int | None:
        octets = self.octets(nom)
        if octets is None or self.genre(nom) not in (4, 11) or len(octets) not in (4, 8):
            return None
        return int.from_bytes(octets, "little")

    def montrer(self, nom: str) -> str | int | None:
        # Les valeurs « V » des comptes gardent les empreintes des mots de passe.
        if re.match(r"SAM\\Domains\\Account\\Users\\[0-9A-F]+$", self.chemin, re.I) and nom != "F":
            return "(non recopié)"
        for lire in (self.nombre, self.texte):
            if (valeur := lire(nom)) is not None:
                return valeur
        return (self.octets(nom) or b"").hex()


# --- Ce que chaque ruche apprend


def _reglage(cle: Cle | None, nom: str, valeur: object, date: str | None = None) -> Iterator[Lu]:
    if cle and valeur is not None:
        genre = "reglage" if date else None
        yield "reglage_windows", date, genre, {"nom": nom, "valeur": valeur}, [cle.ligne]


def _demarrages(ruche: Ruche, racine: str, utilisateur: str | None) -> Iterator[Lu]:
    def lancement(cle: Cle, nom: str, commande: str | None) -> Lu:
        d = {
            "nom": _couper(nom), "commande": commande, "emplacement": cle.chemin[:500],
            "utilisateur": utilisateur,
        }  # fmt: skip
        return "demarrage_automatique", cle.date, "modification", d, [cle.ligne]

    for branche in ("", "Wow6432Node\\"):
        for fin in ("Run", "RunOnce", r"Policies\Explorer\Run"):
            if cle := ruche.cle(f"{racine}{branche}{COURANTE}\\{fin}"):
                for nom in cle.noms():
                    if commande := cle.texte(nom):
                        yield lancement(cle, nom or "(par défaut)", commande)


def lire_software(ruche: Ruche, comptes: dict[str, str]) -> Iterator[Lu]:
    for cle in ruche.cles(r"Microsoft\Windows NT\CurrentVersion\ProfileList"):
        if dossier := cle.texte("ProfileImagePath"):
            comptes[cle.nom] = dossier.rpartition("\\")[2]
    if cle := ruche.cle(r"Microsoft\Windows NT\CurrentVersion"):
        version = [cle.texte("ProductName"), cle.texte("DisplayVersion") or cle.texte("ReleaseId")]
        if numero := cle.texte("CurrentBuildNumber"):
            version.append(f"build {numero}.{cle.nombre('UBR') or 0}")
        yield from _reglage(cle, "Version de Windows", " ".join(filter(None, version)) or None)
        installee = _date(EPOQUE_UNIX, (cle.nombre("InstallDate") or 0) * 10**6)
        yield from _reglage(cle, "Installation de Windows", installee, installee)
        yield from _reglage(cle, "Propriétaire déclaré", cle.texte("RegisteredOwner"))
    yield from _demarrages(ruche, "", None)
    yield from _programmes(ruche, "", None)
    if cle := ruche.cle(r"Microsoft\Windows NT\CurrentVersion\Winlogon"):
        # Leur valeur normale est connue : seul un ajout se remarque.
        for nom, normales in (
            ("Shell", ("explorer.exe",)),
            ("Userinit", (r"c:\windows\system32\userinit.exe", "userinit.exe")),
        ):
            valeur = cle.texte(nom)
            if valeur and valeur.lower().strip(", ") not in normales:
                d = {
                    "nom": nom, "commande": valeur, "emplacement": cle.chemin, "utilisateur": None,
                }  # fmt: skip
                yield "demarrage_automatique", cle.date, "modification", d, [cle.ligne]
    for cle in ruche.cles(r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options"):
        if commande := cle.texte("Debugger"):
            d = {
                "nom": f"À la place de {cle.nom}"[:500], "commande": commande,
                "emplacement": cle.chemin[:500], "utilisateur": None,
            }  # fmt: skip
            yield "demarrage_automatique", cle.date, "modification", d, [cle.ligne]


def _programmes(ruche: Ruche, racine: str, utilisateur: str | None) -> Iterator[Lu]:
    """La liste « Programmes et fonctionnalités » du panneau de configuration."""
    for branche in ("", "Wow6432Node\\"):
        for cle in ruche.cles(f"{racine}{branche}{COURANTE}\\Uninstall"):
            nom = cle.texte("DisplayName")
            if not nom or cle.nombre("SystemComponent"):
                continue
            jour = re.fullmatch(r"(\d{4})(\d\d)(\d\d)", cle.texte("InstallDate") or "")
            d = {
                "nom": nom, "version": cle.texte("DisplayVersion"),
                "editeur": cle.texte("Publisher"), "dossier": cle.texte("InstallLocation"),
                "installe_le": "-".join(jour.groups()) if jour else None,
                "commande": cle.texte("UninstallString"), "utilisateur": utilisateur,
            }  # fmt: skip
            yield "programme_installe", cle.date, "modification", d, [cle.ligne]


def _administrateurs(ruche: Ruche) -> set[int]:
    """Les numéros des comptes de la machine membres du groupe Administrateurs."""
    cle = ruche.cle(r"SAM\Domains\Builtin\Aliases\00000220")
    c = cle.octets("C") if cle else None
    if not c or len(c) < 52:
        return set()
    place, _, nombre = struct.unpack_from("<3I", c, 40)
    place += 52
    trouves = set()
    for _ in range(min(nombre, 10_000)):
        if place + 8 > len(c):
            break
        longueur = 8 + 4 * c[place + 1]
        # S-1-5-21-… : un compte de cette machine ou d'un domaine.
        if longueur == 28 and place + 28 <= len(c):
            trouves.add(struct.unpack_from("<I", c, place + 24)[0])
        place += longueur
    return trouves


def lire_sam(ruche: Ruche, _: dict[str, str]) -> Iterator[Lu]:
    administrateurs = _administrateurs(ruche)
    for cle in ruche.cles(r"SAM\Domains\Account\Users\Names"):
        # Le numéro du compte est rangé dans le type de la valeur, pas dans la valeur.
        rid = cle.genre("")
        fiche = ruche.cle(f"SAM\\Domains\\Account\\Users\\{rid:08X}") if rid else None
        f = fiche.octets("F") if fiche else None
        if not f or len(f) < 68:
            continue
        (drapeaux,) = struct.unpack_from("<H", f, 56)
        d = {
            "nom": _couper(cle.nom), "numero": rid, "administrateur": rid in administrateurs,
            "desactive": bool(drapeaux & 1), "connexions": struct.unpack_from("<H", f, 66)[0],
            "derniere_connexion": _filetime(f, 8), "mot_de_passe_change_le": _filetime(f, 24),
            "dernier_echec": _filetime(f, 40),
        }  # fmt: skip
        yield "compte_windows", cle.date, "creation", d, [cle.ligne, fiche.ligne]


def _services(ruche: Ruche, jeu: str) -> Iterator[Lu]:
    lus = []
    for cle in ruche.cles(f"{jeu}\\Services"):
        commande = cle.texte("ImagePath")
        parametres = cle.fille("Parameters")
        dll = (parametres.texte("ServiceDll") if parametres else None) or cle.texte("ServiceDll")
        if not commande and not dll:
            continue
        lignes = [cle.ligne, *([parametres.ligne] if parametres and dll else [])]
        d = {
            "nom": _couper(cle.nom), "nom_affiche": cle.texte("DisplayName"),
            "commande": commande, "bibliotheque": dll,
            "demarrage": DEMARRAGES.get(cle.nombre("Start"), "inconnu"),
            "compte": cle.texte("ObjectName"), "pilote": (cle.nombre("Type") or 0) in (1, 2, 8),
        }  # fmt: skip
        ailleurs = any(x and not WINDOWS_SEUL.match(x) for x in (commande, dll))
        lus.append((not ailleurs, ("service_windows", cle.date, "modification", d, lignes)))
    # Les programmes rangés hors des dossiers de Windows passent devant.
    yield from (lu for _, lu in sorted(lus, key=lambda x: x[0]))


def _shimcache(ruche: Ruche, jeu: str) -> Iterator[Lu]:
    cle = ruche.cle(f"{jeu}\\Control\\Session Manager\\AppCompatCache")
    donnees = cle.octets("AppCompatCache") if cle else None
    if not donnees or len(donnees) < 4:
        return
    place = struct.unpack_from("<I", donnees)[0]
    if place == 0xBADC0FEE:
        yield from _shimcache_7(cle, donnees)
        return
    if place not in (0x30, 0x34, 0x80):
        return
    while donnees[place : place + 4] == b"10ts" and place + 14 <= len(donnees):
        longueur, lettres = struct.unpack_from("<IH", donnees, place + 8)
        fin = place + 14 + lettres
        if fin + 8 > len(donnees):
            break
        programme = donnees[place + 14 : fin].decode("utf-16-le", errors="replace")
        # Une application du magasin y met une suite de champs, pas un chemin.
        if "\t" not in programme and programme.strip("\0"):
            date = _filetime(donnees, fin)
            yield (
                "execution_programme", date, "modification" if date else None,
                _execution("ShimCache", programme), [cle.ligne],
            )  # fmt: skip
        place += 12 + longueur


def _shimcache_7(cle: Cle, donnees: bytes) -> Iterator[Lu]:
    """Windows 7 et Server 2008 R2 : une table, puis les chemins qu'elle désigne."""
    nombre = struct.unpack_from("<I", donnees, 4)[0]
    # En 64 bits, quatre octets vides alignent l'adresse du chemin.
    large = len(donnees) >= 136 and donnees[132:136] == bytes(4)
    pas, forme = (48, "<HHIQQII") if large else (32, "<HHIQII")
    for i in range(min(nombre, 1024)):
        if 128 + (i + 1) * pas > len(donnees):
            break
        champs = struct.unpack_from(forme, donnees, 128 + i * pas)
        longueur, place, date, drapeaux = (
            champs[k] for k in ((0, 3, 4, 5) if large else (0, 2, 3, 4))
        )
        programme = donnees[place : place + longueur].decode("utf-16-le", errors="replace")
        if not programme.strip("\0"):
            continue
        date = _date(EPOQUE_WINDOWS, date // 10)
        d = _execution("ShimCache", programme.removeprefix("\\??\\"), lance=bool(drapeaux & 2))
        yield "execution_programme", date, "modification" if date else None, d, [cle.ligne]


def _execution(preuve: str, programme: str, **autres: object) -> dict:
    vide = dict.fromkeys(("utilisateur", "nombre", "sha1", "octets", "editeur"))
    return {"programme": _couper(programme), "preuve": preuve} | vide | autres


def lire_system(ruche: Ruche, comptes: dict[str, str]) -> Iterator[Lu]:
    choix = ruche.cle("Select")
    jeu = f"ControlSet{(choix.nombre('Current') if choix else None) or 1:03d}"
    if cle := ruche.cle(f"{jeu}\\Control\\ComputerName\\ComputerName"):
        yield from _reglage(cle, "Nom de l'ordinateur", cle.texte("ComputerName"))
    if cle := ruche.cle(f"{jeu}\\Control\\TimeZoneInformation"):
        yield from _reglage(cle, "Fuseau horaire", cle.texte("TimeZoneKeyName"))
        biais = cle.nombre("ActiveTimeBias")
        if biais is not None:
            # Minutes à ajouter à l'heure locale pour avoir l'heure UTC, sur 32 bits signés.
            minutes = -(biais - (1 << 32) if biais >> 31 else biais)
            signe = "-" if minutes < 0 else "+"
            decalage = f"UTC{signe}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}"
            yield from _reglage(cle, "Décalage de l'heure locale", decalage)
    if cle := ruche.cle(f"{jeu}\\Control\\Windows"):
        arret = _filetime(cle.octets("ShutdownTime"))
        yield from _reglage(cle, "Dernier arrêt normal", arret, arret)
    if cle := ruche.cle(f"{jeu}\\Control\\Terminal Server"):
        refus = cle.nombre("fDenyTSConnections")
        etat = None if refus is None else "refusé" if refus else "accepté"
        yield from _reglage(cle, "Bureau à distance", etat)
    for cle in ruche.cles(f"{jeu}\\Services\\Tcpip\\Parameters\\Interfaces"):
        adresse = cle.texte("IPAddress") or cle.texte("DhcpIPAddress")
        if adresse and adresse != "0.0.0.0":  # noqa: S104
            yield from _reglage(cle, "Adresse réseau", adresse)
    yield from _services(ruche, jeu)
    for service in ("bam", "dam"):
        for milieu in (r"State\UserSettings", "UserSettings"):
            for cle in ruche.cles(f"{jeu}\\Services\\{service}\\{milieu}"):
                for nom in cle.noms():
                    date = _filetime(cle.octets(nom)) if "\\" in nom else None
                    if date:
                        d = _execution("BAM", nom, utilisateur=comptes.get(cle.nom, cle.nom))
                        yield "execution_programme", date, "execution", d, [cle.ligne]
    yield from _shimcache(ruche, jeu)
    proprietes = r"Properties\{83da6326-97a6-4088-9453-a1923f573b29}"
    for modele in ruche.cles(f"{jeu}\\Enum\\USBSTOR"):
        for cle in modele.filles():
            dates, lignes = {}, [cle.ligne]
            for numero in ("0064", "0066", "0067"):
                if propriete := cle.fille(f"{proprietes}\\{numero}"):
                    dates[numero] = _filetime(propriete.octets(""))
                    lignes.append(propriete.ligne)
            # Windows 7 : la première connexion est rangée plus bas. Il ne note pas la dernière ;
            # la date de la clé, réécrite à chaque branchement, la remplace.
            estimee = False
            for numero in ("00000065", "00000064"):
                ancienne = cle.fille(f"{proprietes}\\{numero}\\00000000")
                if ancienne and not dates.get("0064"):
                    dates["0064"] = _filetime(ancienne.octets("Data"))
                    lignes.append(ancienne.ligne)
                    estimee = not dates.get("0066")
            if estimee:
                dates["0066"] = cle.date
            date = dates.get("0066") or dates.get("0064")
            d = {
                "nom": cle.texte("FriendlyName") or _couper(modele.nom),
                # Un « & » en deuxième place : un numéro donné par Windows, pas par l'appareil.
                "numero_de_serie": _couper(cle.nom), "numero_fiable": cle.nom[1:2] != "&",
                "premiere_connexion": dates.get("0064"), "derniere_connexion": dates.get("0066"),
                "dernier_retrait": dates.get("0067"), "date_estimee": estimee,
            }  # fmt: skip
            yield "peripherique_usb", date, "connexion" if date else None, d, lignes


def lire_amcache(ruche: Ruche, _: dict[str, str]) -> Iterator[Lu]:
    for cle in ruche.cles(r"Root\InventoryApplicationFile"):
        if not (programme := cle.texte("LowerCaseLongPath")):
            continue
        empreinte = re.fullmatch(r"0000([0-9a-f]{40})", cle.texte("FileId") or "")
        d = _execution(
            "Amcache", programme, sha1=empreinte[1] if empreinte else None,
            octets=cle.nombre("Size"), editeur=cle.texte("Publisher"),
        )  # fmt: skip
        yield "execution_programme", cle.date, "inventaire", d, [cle.ligne]


def _saisie(cle: Cle, genre: str, valeur: str | None, utilisateur: str, datee: bool) -> Lu:
    """Windows ne date que la clé : cette date ne vaut que pour la dernière saisie."""
    d = {"genre": genre, "valeur": valeur, "utilisateur": utilisateur}
    date = cle.date if datee else None
    return "saisie_windows", date, "saisie" if date else None, d, [cle.ligne]


def _recherches(ruche: Ruche, utilisateur: str) -> Iterator[Lu]:
    """Mots cherchés, partages réseau, adresses tapées et comptes de messagerie."""
    explorateur = f"Software\\{COURANTE}\\Explorer"
    if cle := ruche.cle(f"{explorateur}\\WordWheelQuery"):
        for rang, numero in enumerate(dossiers.ordre(cle.octets("MRUListEx"))):
            if mot := _utf16(cle.octets(str(numero))):
                yield _saisie(cle, "Recherche dans l'Explorateur", mot, utilisateur, rang == 0)
    if cle := ruche.cle(f"{explorateur}\\Map Network Drive MRU"):
        for rang, lettre in enumerate(cle.texte("MRUList") or ""):
            if partage := cle.texte(lettre):
                yield _saisie(cle, "Lecteur réseau connecté", partage, utilisateur, rang == 0)
    for cle in ruche.cles(f"{explorateur}\\MountPoints2"):
        if cle.nom.startswith("##"):
            partage = _couper(cle.nom.replace("#", "\\"))
            yield _saisie(cle, "Partage réseau ouvert", partage, utilisateur, True)
    if cle := ruche.cle(r"Software\Microsoft\Internet Explorer\TypedURLs"):
        for nom in sorted(cle.noms(), key=lambda n: (len(n), n)):
            lieu = "Adresse tapée dans Internet Explorer"
            yield _saisie(cle, lieu, cle.texte(nom), utilisateur, nom == "url1")
    racines = [r"Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles"]
    racines += [f"{c.chemin}\\Outlook\\Profiles" for c in ruche.cles(r"Software\Microsoft\Office")]
    vus = set()
    for profil in (p for racine in racines for p in ruche.cles(racine)):
        for cle in ruche.cles(f"{profil.chemin}\\{COMPTES_OUTLOOK}"):
            compte = cle.texte("Account Name") or _utf16(cle.octets("Account Name"))
            if compte and "@" in compte and compte not in vus:
                vus.add(compte)
                yield _saisie(cle, "Compte de messagerie d'Outlook", compte, utilisateur, True)


def _utf16(octets: bytes | None) -> str | None:
    if not octets:
        return None
    lu = octets[: len(octets) // 2 * 2].decode("utf-16-le", errors="replace").split("\0")[0]
    return _couper(lu) or None


def _ouvert(source: str, chemin: str, lu: dict, utilisateur: str, programme: str | None) -> dict:
    """Les mêmes champs que les raccourcis lus par le moteur des documents."""
    vide = ("arguments", "volume", "serie_du_volume", "cible_creee_le", "ordinateur", "ouvertures")
    return dict.fromkeys(vide) | {
        "cible": _couper(chemin), "octets": lu["octets"], "cible_modifiee_le": lu["modifie_le"],
        "support": "partage réseau" if chemin.startswith("\\\\") else None,
        "source": source, "programme": programme, "utilisateur": utilisateur,
    }  # fmt: skip


def _dossiers(ruche: Ruche, racine: str, utilisateur: str) -> Iterator[Lu]:
    """« ShellBags » : les dossiers ouverts dans l'Explorateur, supports retirés compris."""
    pile = [(ruche.cle(racine), "", 0)]
    while pile:
        cle, parent, profondeur = pile.pop()
        if not cle or profondeur > DOSSIERS_PROFONDEUR_MAX:
            continue
        rangs = dossiers.ordre(cle.octets("MRUListEx"))
        for nom in sorted(filter(str.isdecimal, cle.noms()), key=int):
            try:
                lus = dossiers.elements(cle.octets(nom) or b"")
            except OSError:
                continue
            chemin = dossiers.joindre(parent, lus)
            if chemin is None or not lus:
                continue
            pile.append((cle.fille(nom), chemin, profondeur + 1))
            if chemin and lus[-1]["genre"] != "root_folder":
                # Windows ne date que la clé : sa date est celle du dernier dossier ouvert.
                date = cle.date if rangs[:1] == [int(nom)] else None
                d = _ouvert(
                    "Dossier ouvert (ShellBags)", chemin, lus[-1], utilisateur, "Explorateur"
                )
                yield "fichier_ouvert", date, "ouverture", d, [cle.ligne]


def _fenetres(ruche: Ruche, utilisateur: str) -> Iterator[Lu]:
    """Fichiers et dossiers choisis dans une fenêtre « Ouvrir » ou « Enregistrer sous »."""
    base = f"Software\\{COURANTE}\\Explorer\\ComDlg32"
    lieux = [(c, False) for c in ruche.cles(f"{base}\\OpenSavePidlMRU") if c.nom != "*"]
    lieux += [(c, True) for c in [ruche.cle(f"{base}\\LastVisitedPidlMRU")] if c]
    for cle, avec_programme in lieux:
        for rang, numero in enumerate(dossiers.ordre(cle.octets("MRUListEx"))):
            octets, programme = cle.octets(str(numero)) or b"", None
            if avec_programme:
                # Le nom du programme, puis le dossier où il a ouvert ou enregistré.
                programme = _utf16(octets)
                octets = octets[2 * len(programme or "") + 2 :]
            try:
                lus = dossiers.elements(octets)
            except OSError:
                continue
            if lus and (chemin := dossiers.joindre("", lus)):
                d = _ouvert(
                    "Fenêtre Ouvrir ou Enregistrer", chemin, lus[-1], utilisateur, programme
                )
                yield "fichier_ouvert", cle.date if rang == 0 else None, "ouverture", d, [cle.ligne]


def lire_classe(utilisateur: str) -> Callable[[Ruche, dict[str, str]], Iterator[Lu]]:
    racine = r"Local Settings\Software\Microsoft\Windows\Shell\BagMRU"
    return lambda ruche, _: _dossiers(ruche, racine, utilisateur)


def lire_compte(utilisateur: str) -> Callable[[Ruche, dict[str, str]], Iterator[Lu]]:
    def lire(ruche: Ruche, _: dict[str, str]) -> Iterator[Lu]:
        yield from _demarrages(ruche, "Software\\", utilisateur)
        yield from _programmes(ruche, "Software\\", utilisateur)
        yield from _recherches(ruche, utilisateur)
        yield from _dossiers(ruche, r"Software\Microsoft\Windows\Shell\BagMRU", utilisateur)
        yield from _fenetres(ruche, utilisateur)
        explorateur = f"Software\\{COURANTE}\\Explorer"
        for guide in ruche.cles(f"{explorateur}\\UserAssist"):
            if not (cle := guide.fille("Count")):
                continue
            for nom in cle.noms():
                octets = cle.octets(nom) or b""
                programme = codecs.decode(nom, "rot13")
                if len(octets) < 68 or programme.startswith("UEME_"):
                    continue
                dossier, _, reste = programme.partition("\\")
                if connu := DOSSIERS_CONNUS.get(dossier.upper()):
                    programme = f"{connu}\\{reste}"
                nombre, date = struct.unpack_from("<I", octets, 4)[0], _filetime(octets, 60)
                if date:
                    d = _execution("UserAssist", programme, utilisateur=utilisateur, nombre=nombre)
                    yield "execution_programme", date, "execution", d, [cle.ligne]
        if cle := ruche.cle(f"{explorateur}\\RunMRU"):
            for rang, lettre in enumerate(cle.texte("MRUList") or ""):
                if saisie := cle.texte(lettre):
                    saisie = saisie.removesuffix("\\1")
                    yield _saisie(cle, "Fenêtre Exécuter", saisie, utilisateur, rang == 0)
        if cle := ruche.cle(f"{explorateur}\\TypedPaths"):
            for nom in sorted(cle.noms(), key=lambda n: (len(n), n)):
                lieu = "Barre d'adresse de l'Explorateur"
                yield _saisie(cle, lieu, cle.texte(nom), utilisateur, nom == "url1")
        for cle in ruche.cles(r"Software\Microsoft\Terminal Server Client\Servers"):
            compte = cle.texte("UsernameHint")
            valeur = f"{cle.nom} (compte {compte})" if compte else cle.nom
            yield _saisie(cle, "Bureau à distance vers", _couper(valeur), utilisateur, True)
        for cle in ruche.cles(r"Software\Sysinternals"):
            if cle.nombre("EulaAccepted"):
                yield _saisie(cle, "Outil Sysinternals lancé", cle.nom, utilisateur, True)

    return lire


LECTEURS = {
    "SOFTWARE": lire_software, "SAM": lire_sam, "SYSTEM": lire_system, "AMCACHE": lire_amcache,
}  # fmt: skip


# --- Choix et copie des ruches


def _retenir(fichiers: Iterable[dict]) -> tuple[list[tuple[str, dict]], dict]:
    choisies, suites = [], {}
    for constat in _presents(fichiers):
        d = constat["donnees"]
        if d["chemin"].upper().endswith(SUITES):
            if RUCHE.fullmatch(d["chemin"][:-5]):
                suites[d["partition"], d["chemin"].upper()] = d
        elif m := RUCHE.fullmatch(d["chemin"]):
            genre = next(
                (g for g in ("amcache", "compte", "classe") if m[g]), m["nom"] or ""
            ).upper()
            choisies.append((genre, d))
    # Par volume : un disque peut porter deux Windows, chacun avec ses comptes.
    return sorted(choisies, key=lambda c: (c[1]["partition"], ORDRE.index(c[0]))), suites


def _empreinte(fichier: Path) -> str:
    empreinte = hashlib.sha256()
    with fichier.open("rb") as f:
        while bloc := f.read(BLOC):
            empreinte.update(bloc)
    return empreinte.hexdigest()


def lire(fichiers: Iterable[dict], copier: Copier, bruts: Path, travail: Path) -> Registre:
    registre, ligne = Registre(), 0
    travail.mkdir(exist_ok=True)
    choisies, suites = _retenir(fichiers)
    if not choisies:
        return registre
    comptes: dict[int, dict[str, str]] = {}
    copie = travail / "ruche-lue"
    with (bruts / TRANSCRIPTION).open("w", encoding="utf-8", newline="\n") as transcription:
        for rang, (genre, d) in enumerate(choisies):
            ruche = None
            try:
                if (
                    rang >= RUCHES_MAX or d["octets"] > OCTETS_MAX
                    or shutil.disk_usage(travail).free - RESERVE < 2 * d["octets"]
                    or not copier(d["entree"], d["partition"], copie)
                ):  # fmt: skip
                    raise Illisible
                sha256, journaux = _empreinte(copie), []
                for fin in SUITES:
                    suite = suites.get((d["partition"], d["chemin"].upper() + fin))
                    voisin = Path(f"{copie}{fin}")
                    if suite and suite["octets"] <= JOURNAL_OCTETS_MAX and copier(
                        suite["entree"], suite["partition"], voisin
                    ):  # fmt: skip
                        journaux.append(voisin)
                if not completer(copie, journaux):
                    registre.en_retard.append(d["chemin"])
                registre.ruches.append({"chemin": d["chemin"], "sha256": sha256})
                ruche = Ruche(copie, d["chemin"], transcription, ligne)
                m = RUCHE.fullmatch(d["chemin"])
                lecteur = LECTEURS.get(genre) or (
                    lire_classe(m["classe"]) if m["classe"] else lire_compte(m["compte"])
                )
                commun = {k: d[k] for k in ("chemin", "partition", "entree")} | {"sha256": sha256}
                # Un par un : une ruche abîmée garde ce qui s'y lit avant le défaut.
                for lu, date, type_date, donnees, lignes in lecteur(
                    ruche, comptes.setdefault(d["partition"], {})
                ):
                    sources = [{"fichier": f"bruts/{TRANSCRIPTION}", "ligne": n} for n in lignes]
                    registre.constats.append(
                        {
                            "type": lu, "date": date, "type_date": type_date if date else None,
                            "sources": sources, "donnees": donnees | commun,
                        }
                    )  # fmt: skip
            except (Illisible, OSError, struct.error):
                # pyregf signale une ruche abîmée par OSError.
                registre.illisibles.append(d["chemin"])
            finally:
                if ruche:
                    ligne = ruche.ligne
                    ruche.fermer()
                for reste in travail.glob(f"{copie.name}*"):
                    reste.unlink()
    # Les lancements certains passent avant les programmes seulement connus de Windows.
    registre.constats.sort(key=lambda c: PREUVES.index(c["donnees"].get("preuve", PREUVES[0])))
    return registre
