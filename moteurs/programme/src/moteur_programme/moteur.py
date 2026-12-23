"""Moteur des programmes suspects : capa, YARA et FLOSS, sans jamais lancer le fichier examiné."""

import json
import shutil
import sys
import zipfile
import zlib
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from importlib.metadata import version
from pathlib import Path

from . import examen as examen_a_part
from .echange import Bilan, Echec, lancer, servir

FICHIERS_MAX = 20
OCTETS_MAX = 200 * 1024**2
# Au-delà, l'étude du code prendrait des heures.
CODE_MAX = 16 * 1024**2
DELAIS = {"examen": 600, "capa": 1200, "floss": 1200}
# Le mot de passe convenu entre analystes pour échanger des programmes malveillants.
MOT_DE_PASSE = b"infected"
# Une archive qui contient l'un de ces fichiers est elle-même un document ou un programme.
DOCUMENTS = {"[Content_Types].xml", "META-INF/MANIFEST.MF", "AndroidManifest.xml", "mimetype"}
TEXTES_MAX = 2_000
DECHIFFRES = {
    "decoded_strings": "déchiffré par le programme", "stack_strings": "construit en mémoire",
    "tight_strings": "construit en mémoire",
}  # fmt: skip
ILLISIBLE = (OSError, EOFError, RuntimeError, ValueError, NotImplementedError, zlib.error,
             zipfile.BadZipFile)  # fmt: skip


@dataclass
class Fichier:
    nom: str
    chemin: Path
    numero: int
    examen: dict = field(default_factory=dict)
    capacites: list[dict] = field(default_factory=list)
    textes: list[dict] = field(default_factory=list)
    limites: list[str] = field(default_factory=list)


def _membres(copie: Path) -> list[zipfile.ZipInfo] | None:
    """Les fichiers d'une archive d'emballage, ou rien si la copie s'examine telle quelle."""
    if not zipfile.is_zipfile(copie):
        return None
    try:
        with zipfile.ZipFile(copie) as z:
            fiches = [x for x in z.infolist() if not x.is_dir()]
    except ILLISIBLE as e:
        raise Echec("L'archive est abîmée.") from e
    # Un programme peut finir par une archive : c'est lui qu'il faut examiner.
    with copie.open("rb") as f:
        if f.read(2) != b"PK" or DOCUMENTS & {x.filename for x in fiches}:
            return None
    return fiches


def preparer(copie: Path, travail: Path) -> tuple[list[Fichier], list[str]]:
    """Les fichiers à examiner, et le nom de ceux qui n'ont pas pu l'être. Aucun nom de l'archive ne
    sert à écrire."""
    fiches = _membres(copie)
    if fiches is None:
        if copie.stat().st_size > OCTETS_MAX:
            raise Echec("Ce fichier dépasse 200 Mo : ce moteur examine des programmes.")
        return [Fichier(copie.name, copie, 0)], []
    if not fiches:
        raise Echec("L'archive est vide.")
    fichiers, ecartes = [], [x.filename for x in fiches[FICHIERS_MAX:]]
    with zipfile.ZipFile(copie) as z:
        for numero, fiche in enumerate(fiches[:FICHIERS_MAX]):
            cible = travail / f"fichier-{numero}"
            try:
                if fiche.file_size > OCTETS_MAX:
                    raise ValueError
                with z.open(fiche, pwd=MOT_DE_PASSE) as source, cible.open("wb") as f:
                    if _copier(source, f):
                        raise ValueError
            except ILLISIBLE:
                cible.unlink(missing_ok=True)
                ecartes.append(fiche.filename)
                continue
            fichiers.append(Fichier(_propre(fiche.filename), cible, numero))
    if not fichiers:
        raise Echec(
            "Aucun fichier de l'archive n'a pu être lu. Le mot de passe attendu est « infected »,"
            " sans chiffrement AES."
        )
    return fichiers, ecartes


def _copier(source, cible) -> bool:
    """Vrai si la source dépasse la limite, quoi que l'archive ait annoncé."""
    reste = OCTETS_MAX
    while reste > 0 and (bloc := source.read(min(1024**2, reste))):
        cible.write(bloc)
        reste -= len(bloc)
    return bool(source.read(1))


def _propre(nom: str) -> str:
    return nom.encode("utf-8", errors="replace").decode()[-300:]


def _lire_json(chemin: Path) -> dict | None:
    try:
        return json.loads(chemin.read_text(encoding="utf-8", errors="replace"))
    except ValueError:
        return None


def _adresse(valeur: object) -> str | None:
    return hex(valeur) if isinstance(valeur, int) and valeur >= 0 else None


def lire_capa(resultat: dict) -> list[dict]:
    capacites = []
    for nom, regle in resultat["rules"].items():
        meta = regle["meta"]
        domaine = meta.get("namespace") or ""
        # Les règles de bibliothèque servent aux autres ; « internal » décrit les limites de capa.
        if meta.get("lib") or domaine.startswith("internal"):
            continue
        endroits = [_adresse(m[0].get("value")) for m in regle["matches"]]
        capacites.append({
            "nom": nom, "domaine": domaine or None,
            "techniques": "\n".join(
                " : ".join(filter(None, (f"{a['id']} {a['technique']}", a["subtechnique"])))
                for a in meta.get("attack") or []
            ) or None,
            "comportements": "\n".join(f"{m['id']} {m['behavior']}" for m in meta.get("mbc") or [])
            or None,
            "nombre": len(endroits), "endroits": ", ".join([x for x in endroits if x][:10]) or None,
        })  # fmt: skip
    return sorted(capacites, key=lambda c: (not c["techniques"], c["domaine"] or "~", c["nom"]))


# Ce que capa sait mal étudier, d'après ses règles « internal/limitation ».
LIMITES = {
    "packer": "programme compressé", "installer": "programme d'installation",
    "autoit": "script AutoIt", "autohotkey": "script AutoHotkey",
    "visual basic": "programme Visual Basic", ".net single file": "programme .NET en un fichier",
}  # fmt: skip


def limites_de_capa(resultat: dict) -> list[str]:
    noms = [n for n, r in resultat["rules"].items()
            if (r["meta"].get("namespace") or "").startswith("internal/limitation")]  # fmt: skip
    clairs = (next((v for k, v in LIMITES.items() if k in n.lower()), n) for n in noms)
    return [f"capa prévient que son étude est incomplète ({x})" for x in clairs]


def lire_floss(resultat: dict) -> list[dict]:
    vus: dict[tuple[str, str], str | None] = {}
    for genre, nature in DECHIFFRES.items():
        for x in resultat["strings"].get(genre) or []:
            endroit = x.get("decoded_at") or x.get("program_counter")
            vus.setdefault((nature, x["string"][:1000]), _adresse(endroit))
    return [{"nature": n, "texte": t, "position": p} for (n, t), p in vus.items()]


class Programmes:
    def __init__(self, regles: Path = Path("/opt/regles"), outils: Path = Path("/opt/moteur/bin")):
        self.regles, self.outils = regles, outils

    def _lancer(self, outil: str, fichier: Fichier, arguments: list[str], bruts: Path) -> tuple:
        nom = f"{outil}-{fichier.numero}"
        programme = sys.executable if outil == "examen" else str(self.outils / outil)
        execution = lancer(
            nom, Path(shutil.which("timeout") or "timeout"),
            ["-k", "10", str(DELAIS[outil]), programme, *arguments], bruts,
        )  # fmt: skip
        return execution, _lire_json(bruts / f"{nom}.json") if execution["code"] == 0 else None

    def _etudier(self, f: Fichier, bruts: Path) -> list[dict]:
        execution, examen = self._lancer(
            "examen", f,
            ["-m", examen_a_part.__name__, str(f.chemin), str(self.regles / "regles.yarc")], bruts,
        )  # fmt: skip
        if examen is None:
            f.limites.append("ce fichier bloque la lecture de son identité et les règles YARA")
            return [execution]
        f.examen = examen
        f.textes = [x | {"position": hex(x["position"])} for x in examen["textes"]]
        if examen["defaut"]:
            f.limites.append(examen["defaut"])
        if examen["forme"] not in ("PE", "ELF"):
            return [execution]
        if f.chemin.stat().st_size > CODE_MAX:
            f.limites.append("code non étudié au-delà de 16 Mo")
            return [execution]
        with ThreadPoolExecutor(2) as ensemble:
            etude = ensemble.submit(
                self._lancer, "capa", f,
                ["-q", "-j", "-r", str(self.regles / "capa"),
                 "-s", str(self.regles / "bibliotheques"), str(f.chemin)], bruts,
            )  # fmt: skip
            # FLOSS ne sait pas lire le code .NET.
            recherche = examen["fiche"]["genre"] != "programme .NET" and ensemble.submit(
                self._lancer, "floss", f, ["-q", "-j", "--no", "static", "--", str(f.chemin)], bruts
            )
        c, capa = etude.result()
        if capa is None:
            f.limites.append("capa n'a pas pu étudier le code" + _delai(c))
        else:
            f.capacites = lire_capa(capa)
            f.limites += limites_de_capa(capa)
        if not recherche:
            return [execution, c]
        t, floss = recherche.result()
        if floss is None:
            f.limites.append("FLOSS n'a pas pu chercher de textes cachés" + _delai(t))
        else:
            f.textes = lire_floss(floss) + f.textes
        return [execution, c, t]

    def analyser(self, copie: Path, bruts: Path) -> Bilan:
        travail = bruts.parent / "travail"
        travail.mkdir(exist_ok=True)
        fichiers, ecartes = preparer(copie, travail)
        executions = [e for f in fichiers for e in self._etudier(f, bruts)]
        entier = not ecartes and not any(f.limites for f in fichiers)
        return Bilan(
            "terminee" if entier else "partielle", _message(fichiers, ecartes),
            _constats(fichiers),
            {
                "outil": "capa, YARA et FLOSS",
                "version": f"capa {version('flare-capa')}, YARA-X {version('yara-x')},"
                f" FLOSS {version('flare-floss')}",
                "moteur": version("moteur-programme"), "commandes": executions,
                "fichiers": len(fichiers), "ecartes": [_propre(n) for n in ecartes[:100]],
            },
        )  # fmt: skip


def _delai(execution: dict) -> str:
    return ", faute de temps" if execution["code"] in (124, 137) else ""


def _constat(type_: str, f: Fichier, outil: str, ligne: int, donnees: dict) -> dict:
    return {
        "type": type_, "date": None, "type_date": None,
        "sources": [{"fichier": f"bruts/{outil}-{f.numero}.json", "ligne": ligne}],
        "donnees": {"fichier": f.nom, **donnees},
    }  # fmt: skip


def _constats(fichiers: list[Fichier]) -> Iterator[dict]:
    for f in fichiers:
        yield _constat("programme_examine", f, "examen", 0, (f.examen.get("fiche") or {}) | {
            "regles": len(f.examen.get("regles") or []), "capacites": len(f.capacites),
            "limites": "\n".join(f.limites) or None,
        })  # fmt: skip
    for f in fichiers:
        sha256 = (f.examen.get("fiche") or {}).get("sha256")
        for regle in f.examen.get("regles") or []:
            yield _constat("regle_yara", f, "examen", 0, regle | {"sha256": sha256})
        for capacite in f.capacites:
            yield _constat("capacite", f, "capa", 0, capacite | {"sha256": sha256})
        for texte in f.textes[:TEXTES_MAX]:
            outil = "floss" if texte["nature"] in DECHIFFRES.values() else "examen"
            yield _constat("texte_programme", f, outil, 0, texte | {"sha256": sha256})


def _message(fichiers: list[Fichier], ecartes: list[str]) -> str:
    regles = sum(len(f.examen.get("regles") or []) for f in fichiers)
    phrases = [
        f"Fichiers examinés, sans être lancés : {len(fichiers)}. Règles YARA reconnues : {regles}."
        f" Capacités relevées : {sum(len(f.capacites) for f in fichiers)}."
    ]
    if not regles:
        phrases.append("Aucune règle reconnue ne prouve pas que le programme est sain.")
    for f in fichiers[:5]:
        phrases += [f"{f.nom[-100:]} : {x}." for x in f.limites[:4]]
    if (n := sum(max(len(f.textes) - TEXTES_MAX, 0) for f in fichiers)) > 0:
        phrases.append(f"{n} textes de plus sont dans les sorties brutes.")
    if ecartes:
        noms = ", ".join(_propre(x)[-100:] for x in ecartes[:3])
        phrases.append(f"Fichiers de l'archive non examinés : {len(ecartes)} ({noms}).")
    return " ".join(phrases)[:2000]


def principal() -> None:
    servir(Programmes().analyser)
