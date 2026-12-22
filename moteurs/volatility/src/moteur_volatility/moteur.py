"""Moteur mémoire : attend des demandes dans un dossier et y répond, sans aucun réseau."""

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from urllib.parse import unquote, urlparse

from .conversion import convertir

COMMANDES = (
    "windows.info", "windows.pslist", "windows.psscan", "windows.cmdline", "windows.netscan",
)  # fmt: skip
NOM_DEMANDE = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
ESSAIS_MAX = 2
DELAI_COMMANDE = 2 * 60 * 60
journal = logging.getLogger("moteur")


class Echec(Exception):
    """Le message est destiné à l'analyste."""


@dataclass(frozen=True)
class Dossiers:
    copies: Path = Path("/copies")
    demandes: Path = Path("/demandes")
    resultats: Path = Path("/resultats")
    symboles: Path = Path("/symboles")
    cache: Path = Path("/tmp/cache")  # noqa: S108 - propre au conteneur


def maintenant() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def empreinte(chemin: Path) -> str:
    with chemin.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def ecrire_json(chemin: Path, contenu: dict) -> None:
    partiel = chemin.with_name(chemin.name + ".partiel")
    with partiel.open("w", encoding="utf-8") as f:
        json.dump(contenu, f, ensure_ascii=False, indent=2)
        f.flush()
        os.fsync(f.fileno())
    partiel.rename(chemin)


def lire_demande(chemin: Path, d: Dossiers) -> tuple[Path, str]:
    try:
        demande = json.loads(chemin.read_text(encoding="utf-8"))
        if demande["version"] != 1:
            raise Echec("Cette version de demande n'est pas prise en charge.")
        fichier = (d.copies / demande["fichier"]).resolve()
        attendue = str(demande["sha256"])
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise Echec("Demande illisible.") from e
    if not fichier.is_relative_to(d.copies.resolve()) or not fichier.is_file():
        raise Echec("La copie de travail est introuvable. A-t-elle été détruite ?")
    return fichier, attendue


def lancer(commande: str, copie: Path, dossier: Path, d: Dossiers) -> dict:
    """Lance une commande et garde sa sortie telle quelle."""
    arguments = [
        "vol", "--offline", "--quiet", "--renderer", "json", "--symbol-dirs", str(d.symboles),
        "--cache-path", str(d.cache), "--file", str(copie), commande,
    ]  # fmt: skip
    sortie, erreurs = dossier / f"{commande}.json", dossier / f"{commande}.erreurs.txt"
    debut = time.monotonic()
    with sortie.open("wb") as s, erreurs.open("wb") as e:
        try:
            code = subprocess.run(  # noqa: S603
                [Path(sys.executable).parent / "vol", *arguments[1:]],
                stdout=s, stderr=e, stdin=subprocess.DEVNULL, timeout=DELAI_COMMANDE, check=False,
            ).returncode  # fmt: skip
        except subprocess.TimeoutExpired:
            code = None
    return {
        "nom": commande, "arguments": arguments, "code": code,
        "duree_s": round(time.monotonic() - debut, 1),
    }  # fmt: skip


def lire_sortie(execution: dict, dossier: Path) -> list[dict] | None:
    if execution["code"] != 0:
        return None
    try:
        lignes = json.loads((dossier / f"{execution['nom']}.json").read_text(encoding="utf-8"))
    except ValueError:
        return None
    return lignes if isinstance(lignes, list) else None


def expliquer(echouees: list[str], dossier: Path) -> str:
    textes = "".join(
        (dossier / f"{c}.erreurs.txt").read_text(encoding="utf-8", errors="replace")
        for c in echouees
    )
    if "symbol_table_name" in textes:
        return (
            "Volatility n'a pas reconnu cette capture : ce n'est pas une mémoire Windows, ou la"
            " table de symboles de cette version de Windows n'est pas installée."
        )
    return f"Commandes en échec : {', '.join(echouees)}. Le détail est dans les sorties brutes."


def symboles_utilises(info: list[dict], d: Dossiers) -> dict | None:
    """La table choisie par Volatility : une autre table donnerait d'autres résultats."""
    adresse = next((ligne["Value"] for ligne in info if ligne["Variable"] == "Symbols"), "")
    chemin = Path(unquote(urlparse(adresse).path))
    if not chemin.is_file() or not chemin.is_relative_to(d.symboles):
        return None
    return {"fichier": str(chemin.relative_to(d.symboles)), "sha256": empreinte(chemin)}


def analyser(demande: Path, resultat: Path, d: Dossiers) -> tuple[str, str]:
    copie, attendue = lire_demande(demande, d)
    if empreinte(copie) != attendue:
        raise Echec("La copie de travail diffère de l'original. Créez une nouvelle copie.")

    bruts = resultat / "bruts"
    bruts.mkdir()
    debut = maintenant()
    executions, lues = [], {}
    for commande in COMMANDES:
        execution = lancer(commande, copie, bruts, d)
        executions.append(execution)
        if (lignes := lire_sortie(execution, bruts)) is not None:
            lues[commande] = lignes
        elif commande == "windows.info":
            # Sans système reconnu, les autres commandes échoueraient de la même façon.
            break
    with (resultat / "constats.jsonl").open("w", encoding="utf-8") as f:
        for constat in convertir(lues):
            f.write(json.dumps(constat, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())

    ecrire_json(
        resultat / "manifeste.json",
        {
            "outil": "Volatility 3", "version": version("volatility3"),
            "moteur": version("moteur-volatility"), "debut": debut, "fin": maintenant(),
            "sha256_entree": attendue, "commandes": executions,
            "symboles": symboles_utilises(lues.get("windows.info", []), d),
            "sha256_sorties": {
                str(p.relative_to(resultat)): empreinte(p)
                for p in sorted([*bruts.iterdir(), resultat / "constats.jsonl"])
            },
        },
    )  # fmt: skip
    echouees = [e["nom"] for e in executions if e["nom"] not in lues]
    if not echouees:
        return "terminee", ""
    return ("partielle" if lues else "echouee"), expliquer(echouees, bruts)


def traiter(demande: Path, d: Dossiers) -> None:
    """Une demande a un seul état final. Un arrêt brutal la fait reprendre une fois."""
    resultat = d.resultats / demande.stem
    fichier_etat = resultat / "etat.json"
    essais = 0
    if fichier_etat.exists():
        precedent = json.loads(fichier_etat.read_text(encoding="utf-8"))
        if precedent["etat"] != "en_cours":
            return
        essais = precedent["essais"]
    if essais >= ESSAIS_MAX:
        message = "Le moteur s'est arrêté pendant l'analyse, sans doute par manque de mémoire."
        ecrire_json(fichier_etat, {"etat": "echouee", "message": message, "essais": essais})
        return

    resultat.mkdir(mode=0o750, exist_ok=True)
    ecrire_json(fichier_etat, {"etat": "en_cours", "message": "", "essais": essais + 1})
    shutil.rmtree(resultat / "bruts", ignore_errors=True)
    for nom in ("constats.jsonl", "manifeste.json"):
        (resultat / nom).unlink(missing_ok=True)
    journal.info("Analyse %s : début", demande.stem)
    try:
        etat, message = analyser(demande, resultat, d)
    except Echec as e:
        etat, message = "echouee", str(e)
    except Exception:
        journal.exception("Analyse %s : erreur du moteur", demande.stem)
        etat, message = "echouee", "Erreur du moteur. L'administrateur trouvera le détail."
    ecrire_json(fichier_etat, {"etat": etat, "message": message, "essais": essais + 1})
    journal.info("Analyse %s : %s", demande.stem, etat)


def parcourir(d: Dossiers) -> None:
    demandes = [p for p in d.demandes.glob("*.json") if NOM_DEMANDE.fullmatch(p.stem)]
    for demande in sorted(demandes, key=lambda p: p.stat().st_mtime):
        traiter(demande, d)


def principal() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    d = Dossiers()
    d.cache.mkdir(parents=True, exist_ok=True)
    journal.info("Moteur Volatility %s prêt", version("volatility3"))
    while True:
        parcourir(d)
        time.sleep(2)
