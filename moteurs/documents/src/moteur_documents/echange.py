"""Échange d'un moteur avec la plateforme, par dossiers et sans aucun réseau.

Format : docs/format-analyses.md. Ce fichier est le même dans chaque moteur, qui doit pouvoir être
publié seul. La CI vérifie que les exemplaires sont identiques.
"""

import contextlib
import hashlib
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

NOM_DEMANDE = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
ESSAIS_MAX = 2
DELAI_COMMANDE = 2 * 60 * 60
BLOC = 8 * 1024**2
journal = logging.getLogger("moteur")
# Le signal d'annulation de l'analyse en cours. Un moteur n'en fait qu'une à la fois.
_annulation: Path | None = None


class Echec(Exception):
    """Le message est destiné à l'analyste."""


class Annulee(Exception):
    """L'analyste a annulé sa demande."""


@dataclass(frozen=True)
class Dossiers:
    copies: Path = Path("/copies")
    demandes: Path = Path("/demandes")
    resultats: Path = Path("/resultats")


@dataclass(frozen=True)
class Bilan:
    """Ce qu'un moteur rend. `manifeste` contient au moins l'outil, sa version et ses commandes."""

    etat: str
    message: str
    constats: Iterable[dict]
    manifeste: dict = field(default_factory=dict)


# Reçoit la copie, le dossier des sorties brutes et, si la demande en porte, ses `precisions`.
Analyse = Callable[..., Bilan]


def maintenant() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _verifier_annulation() -> None:
    if _annulation and _annulation.exists():
        raise Annulee


def empreinte(chemin: Path) -> str:
    calcul = hashlib.sha256()
    with chemin.open("rb") as f:
        while bloc := f.read(BLOC):
            _verifier_annulation()
            calcul.update(bloc)
    return calcul.hexdigest()


def _lignes(constats: Iterable[dict]) -> Iterable[str]:
    """Une grosse capture rend un million de constats : l'annulation agit aussi pendant ce temps."""
    for numero, constat in enumerate(constats):
        if numero % 1000 == 0:
            _verifier_annulation()
        yield json.dumps(constat) + "\n"


def _ecrire(chemin: Path, morceaux: Iterable[str]) -> None:
    partiel = chemin.with_name(chemin.name + ".partiel")
    with partiel.open("w", encoding="utf-8") as f:
        f.writelines(morceaux)
        f.flush()
        os.fsync(f.fileno())
    partiel.rename(chemin)


def ecrire_json(chemin: Path, contenu: dict) -> None:
    _ecrire(chemin, [json.dumps(contenu, ensure_ascii=False, indent=2)])


def _attendre(processus: subprocess.Popen) -> int | None:
    """Code de retour, ou None si l'outil dépasse le délai. Une annulation l'interrompt."""
    limite = time.monotonic() + DELAI_COMMANDE
    while time.monotonic() < limite:
        with contextlib.suppress(subprocess.TimeoutExpired):
            return processus.wait(min(1, DELAI_COMMANDE))
        _verifier_annulation()
    return None


def lancer(nom: str, programme: Path, arguments: list[str], bruts: Path) -> dict:
    """Lance l'outil dans le dossier des sorties brutes et garde ce qu'il affiche."""
    debut = time.monotonic()
    with (bruts / f"{nom}.json").open("wb") as s, (bruts / f"{nom}.erreurs.txt").open("wb") as e:
        processus = subprocess.Popen(  # noqa: S603
            [programme, *arguments], cwd=bruts, stdout=s, stderr=e, stdin=subprocess.DEVNULL,
            start_new_session=True,
        )  # fmt: skip
        try:
            code = _attendre(processus)
        finally:
            # Un outil interrompu peut laisser des processus derrière lui.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(processus.pid, signal.SIGKILL)
            processus.wait()
    return {
        "nom": nom, "arguments": [programme.name, *arguments], "code": code,
        "duree_s": round(time.monotonic() - debut, 1),
    }  # fmt: skip


def _lire_demande(chemin: Path, d: Dossiers) -> tuple[Path, str, dict]:
    try:
        demande = json.loads(chemin.read_text(encoding="utf-8"))
        if demande["version"] != 1:
            raise Echec("Cette version de demande n'est pas prise en charge.")
        fichier = (d.copies / demande["fichier"]).resolve()
        attendue = str(demande["sha256"])
        options = {"precisions": demande["precisions"]} if "precisions" in demande else {}
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise Echec("Demande illisible.") from e
    if not fichier.is_relative_to(d.copies.resolve()) or not fichier.is_file():
        raise Echec("La copie de travail est introuvable. A-t-elle été détruite ?")
    return fichier, attendue, options


def _analyser(demande: Path, resultat: Path, d: Dossiers, analyser: Analyse) -> tuple[str, str]:
    copie, attendue, options = _lire_demande(demande, d)
    if empreinte(copie) != attendue:
        raise Echec("La copie de travail diffère de l'original. Créez une nouvelle copie.")
    bruts = resultat / "bruts"
    bruts.mkdir()
    debut = maintenant()
    bilan = analyser(copie, bruts, **options)
    _ecrire(resultat / "constats.jsonl", _lignes(bilan.constats))
    sorties = [p for p in sorted(bruts.rglob("*")) if p.is_file()]
    ecrire_json(
        resultat / "manifeste.json",
        bilan.manifeste
        | {
            "debut": debut, "fin": maintenant(), "sha256_entree": attendue,
            "sha256_sorties": {
                str(p.relative_to(resultat)): empreinte(p)
                for p in [*sorties, resultat / "constats.jsonl"]
            },
        },
    )  # fmt: skip
    return bilan.etat, bilan.message


def traiter(demande: Path, d: Dossiers, analyser: Analyse) -> None:
    """Une demande a un seul état final. Un arrêt brutal la fait reprendre une fois."""
    global _annulation
    _annulation = demande.with_suffix(".annulation")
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
    for nom in ("bruts", "travail"):
        shutil.rmtree(resultat / nom, ignore_errors=True)
    for nom in ("constats.jsonl", "manifeste.json"):
        (resultat / nom).unlink(missing_ok=True)
    journal.info("Analyse %s : début", demande.stem)
    try:
        etat, message = _analyser(demande, resultat, d, analyser)
    except Annulee:
        etat, message = "annulee", ""
        # Sans manifeste, rien n'atteste ces sorties inachevées.
        shutil.rmtree(resultat / "bruts", ignore_errors=True)
        for nom in ("constats.jsonl", "constats.jsonl.partiel"):
            (resultat / nom).unlink(missing_ok=True)
    except Echec as e:
        etat, message = "echouee", str(e)
    except Exception:
        journal.exception("Analyse %s : erreur du moteur", demande.stem)
        etat, message = "echouee", "Erreur du moteur. L'administrateur trouvera le détail."
    finally:
        # Un moteur peut y décompresser la copie : rien n'en reste après l'analyse.
        shutil.rmtree(resultat / "travail", ignore_errors=True)
    ecrire_json(fichier_etat, {"etat": etat, "message": message, "essais": essais + 1})
    journal.info("Analyse %s : %s", demande.stem, etat)


def parcourir(d: Dossiers, analyser: Analyse) -> None:
    demandes = [p for p in d.demandes.glob("*.json") if NOM_DEMANDE.fullmatch(p.stem)]
    for demande in sorted(demandes, key=lambda p: p.stat().st_mtime):
        traiter(demande, d, analyser)


def servir(analyser: Analyse, d: Dossiers | None = None) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    d = d or Dossiers()
    journal.info("Moteur prêt")
    while True:
        # L'administrateur voit ainsi un moteur arrêté avant qu'une demande l'attende.
        (d.resultats / ".vivant").touch()
        parcourir(d, analyser)
        time.sleep(2)
