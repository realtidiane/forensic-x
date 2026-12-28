"""Installe FORENSIC-X dans un volume Docker, pour l'application Windows.

Le volume est monté ici au chemin qu'il a pour Docker : les dossiers donnés par gerer.py à compose sont
donc justes des deux côtés. La demande vient en JSON par l'entrée standard, sans guillemet à protéger.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

PAQUET = Path("/paquet")
BASE = Path(os.environ["FORENSICX_BASE"])
PLATEFORME = BASE / "forensic-x"
DEPLOIEMENT = PLATEFORME / "deploiement"
# Ce qui appartient à cette installation : jamais remplacé.
A_GARDER = {"prive", "donnees", ".env"}
COMPTE = 1000
SYMBOLES = "https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip"


def lancer(*args: str, **options) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=DEPLOIEMENT, check=True, text=True, **options)


def dire(texte: str) -> None:
    print(texte, flush=True)


def quitter_root() -> None:
    """gerer.py refuse root, et les fichiers doivent appartenir au compte que les services utilisent."""
    if BASE.stat().st_uid != COMPTE:
        os.chown(BASE, COMPTE, COMPTE)
    os.setgroups([os.stat("/var/run/docker.sock").st_gid])
    os.setgid(COMPTE)
    os.setuid(COMPTE)
    os.umask(0o077)


def deposer() -> None:
    """Met en place le code de cette version, sans toucher aux clés ni aux données."""
    DEPLOIEMENT.mkdir(parents=True, exist_ok=True)
    for ancien in [*PLATEFORME.iterdir(), *DEPLOIEMENT.iterdir()]:
        if ancien == DEPLOIEMENT or (ancien.parent == DEPLOIEMENT and ancien.name in A_GARDER):
            continue
        if ancien.is_dir() and not ancien.is_symlink():
            shutil.rmtree(ancien)
        else:
            ancien.unlink()
    shutil.copytree(PAQUET / "forensic-x", PLATEFORME, dirs_exist_ok=True, symlinks=True)
    shutil.copy(PAQUET / "version", BASE / "version")


def construire() -> None:
    # compose veut des réglages pour lire son fichier, mais aucun n'entre dans une image. Construire d'abord :
    # un échec ne laisse alors ni clé ni service.
    reglages = {
        f"FORENSICX_{n}": "/tmp" for n in ("COFFRE", "COPIES", "SCELLES", "ANALYSES", "SYMBOLES")
    }
    reglages |= {f"FORENSICX_{n}": "1" for n in ("UID", "GID", "URL", "HOTE")}
    env = os.environ | reglages | {"FORENSICX_ECOUTE": "127.0.0.1"}
    projet = json.loads(
        lancer(
            "docker", "compose", "config", "--format", "json", env=env, stdout=subprocess.PIPE
        ).stdout
    )
    total = sum("build" in s for s in projet["services"].values())
    p = subprocess.Popen(["docker", "compose", "--progress", "plain", "build"], cwd=DEPLOIEMENT, env=env,
                         text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)  # fmt: skip
    faites, fin = set(), []
    dire(f"détail:0 sur {total}")
    for ligne in p.stdout:
        fin = [*fin[-40:], ligne.rstrip()]
        if (m := re.search(r"naming to (\S+)", ligne)) and m[1] not in faites:
            faites.add(m[1])
            dire(f"détail:{len(faites)} sur {total}")
    if p.wait():
        sys.exit("\n".join(fin))


def installer(_: dict) -> None:
    """Peut être relancé après une coupure : ce qui est fait n'est pas refait."""
    dire("étape:programmes")
    deposer()
    construire()
    dire("étape:services")
    if not (DEPLOIEMENT / ".env").exists():
        lancer("python3", "gerer.py", "preparer", stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    lancer(
        "docker",
        "compose",
        "up",
        "-d",
        "--no-build",
        "--wait",
        "--quiet-pull",
        stderr=subprocess.PIPE,
    )


def compte(demande: dict) -> None:
    """Crée le premier compte, administrateur par défaut. Rejoué après une coupure, lui redonne un mot de passe."""
    identifiant = demande["identifiant"]
    roles = demande.get("roles", ["administrateur"])
    liste = lancer(
        "python3", "gerer.py", "lister-comptes", stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ).stdout
    if any(ligne.split(" ")[0] == identifiant for ligne in liste.splitlines()):
        # La coupure a pu tomber entre la création du compte et celle de son rôle.
        role = "import gerer, sys; gerer.keycloak('add-roles', '--uusername', sys.argv[1], *(x for r in sys.argv[2:] for x in ('--rolename', r)))"
        lancer("python3", "-c", role, identifiant, *roles, stderr=subprocess.PIPE)
        commande = ["reinitialiser-compte", identifiant]
    else:
        commande = ["creer-compte", identifiant, demande["prenom"], demande["nom"], demande["courriel"],
                    *roles]  # fmt: skip
    fini = lancer("python3", "gerer.py", *commande, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    dire("provisoire:" + fini.stdout.split()[-1])


def reprendre_cles(_: dict) -> None:
    """Remet la copie des clés d'une ancienne installation, avant que celle-ci n'en crée de nouvelles."""
    DEPLOIEMENT.mkdir(parents=True, exist_ok=True)
    recues = BASE / "cles-recues"
    shutil.rmtree(recues, ignore_errors=True)
    recues.mkdir()
    try:
        with tarfile.open(fileobj=sys.stdin.buffer, mode="r|*") as archive:
            archive.extractall(recues, filter="data")
        placer_cles(recues / "prive", DEPLOIEMENT / "prive")
    except tarfile.TarError as e:
        sys.exit(f"Ce fichier n'est pas une copie des clés : {e}")
    finally:
        shutil.rmtree(recues, ignore_errors=True)


def placer_cles(prive: Path, ici: Path) -> None:
    if not all((prive / "cles" / n).is_file() for n in ("coffre.cle", "scelle.cle", "scelle.pub")):
        sys.exit("Ce fichier ne contient pas les clés de FORENSIC-X.")
    for f in prive.rglob("*"):
        if f.is_symlink() or not (f.is_dir() or f.is_file()):
            sys.exit("Ce fichier n'est pas une copie des clés.")
        f.chmod(0o700 if f.is_dir() else 0o444 if f.parent.name == "mots-de-passe" else 0o600)
    prive.chmod(0o700)
    if not ici.exists():
        prive.rename(ici)
    elif (ici / "cles/coffre.cle").read_bytes() != (prive / "cles/coffre.cle").read_bytes():
        sys.exit("FORENSIC-X a déjà d'autres clés sur ce PC. Elles ne sont jamais remplacées.")


def symboles(_: dict) -> None:
    cible = DEPLOIEMENT / "donnees" / "symboles" / "windows.zip"
    if cible.exists():
        return
    partiel = cible.with_suffix(".partiel")
    with urllib.request.urlopen(SYMBOLES, timeout=60) as r, partiel.open("wb") as f:
        taille, lu = int(r.headers.get("Content-Length") or 0), 0
        while bloc := r.read(4 * 1024 * 1024):
            f.write(bloc)
            lu += len(bloc)
            dire(f"détail:{lu // 10**6} Mo" + (f" sur {taille // 10**6}" if taille else ""))
    if taille and lu != taille:
        sys.exit("Le téléchargement s'est interrompu.")
    partiel.rename(cible)
    lancer("docker", "compose", "restart", "moteur-volatility", stderr=subprocess.DEVNULL)


def cles(_: dict) -> None:
    os.execvp("tar", ["tar", "c", "-C", str(DEPLOIEMENT), "prive"])


def commande(programme: str) -> None:
    os.chdir(DEPLOIEMENT)
    os.execvp("python3", ["python3", programme, *sys.argv[2:]])


ACTIONS = {
    "installer": installer,
    "compte": compte,
    "reprendre-cles": reprendre_cles,
    "symboles": symboles,
    "cles": cles,
    "gerer": lambda _: commande("gerer.py"),
    "sauvegarde": lambda _: commande("sauvegarde.py"),
}

if __name__ == "__main__":
    quitter_root()
    try:
        ACTIONS[sys.argv[1]](json.load(sys.stdin) if sys.argv[1] == "compte" else {})
    except subprocess.CalledProcessError as e:
        sys.exit(f"Échec : {' '.join(map(str, e.cmd[:3]))}\n{e.stderr or ''}")
    except OSError as e:
        sys.exit(f"Échec : {e}")
