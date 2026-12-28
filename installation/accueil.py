"""Installe FORENSIC-X avec Docker seul, sous Windows, Mac ou Linux : docker compose run --rm installer.

Pose les questions, puis lance bureau/paquet/outil.py comme le font les applications de bureau : mêmes noms, même volume.
"""

import json
import os
import re
import socket
import subprocess
import sys
import tarfile
from datetime import datetime
from pathlib import Path

PROJET = "forensicx"
VOLUME = "forensicx-installation"
IMAGE = "forensicx-installateur"
OUTIL = f"{VOLUME}-outil"
GARDE = f"{VOLUME}-garde"
ADRESSE = "https://localhost:8443"
ICI = Path("/ici")
COMMANDE = "docker compose run --rm installer"
FINIE = "/installation/installation-finie"
ROLES = ["responsable", "gardien", "analyste"]

AIDE = f"""{COMMANDE}                          installe, ou reprend une installation coupée
{COMMANDE} arreter                  arrête FORENSIC-X, sans rien effacer
{COMMANDE} relancer                 le relance
{COMMANDE} symboles                 télécharge les tables de Windows (environ 800 Mo)
{COMMANDE} cles                     refait la copie des clés dans ce dossier
{COMMANDE} gerer COMMANDE...        comptes et réglages (gerer --help)
docker compose run --rm -v DOSSIER:/support installer sauvegarde creer /support
docker compose run --rm -v DOSSIER:/support installer sauvegarde restaurer /support"""


def docker(*args: str, **options) -> subprocess.CompletedProcess:
    options.setdefault("capture_output", True)
    return subprocess.run(["docker", *args], text=True, check=False, **options)


def reussir(*args: str, sinon: str) -> str:
    fini = docker(*args)
    if fini.returncode:
        sys.exit(f"\n{sinon}\n{fini.stderr.strip()}")
    return fini.stdout.strip()


def existe(genre: str, nom: str) -> bool:
    return docker(genre, "inspect", nom).returncode == 0


def outil(*args: str, options: tuple[str, ...] = ()) -> list[str]:
    # Le volume est monté au chemin qu'il a pour Docker, seul chemin que les services peuvent monter à leur tour.
    base = reussir(
        "volume", "inspect", "-f", "{{.Mountpoint}}", VOLUME, sinon="FORENSIC-X n'est pas installé."
    )
    return ["docker", "run", "--rm", "-i", "-v", "/var/run/docker.sock:/var/run/docker.sock",
            "-v", f"{VOLUME}:{base}", "-e", f"FORENSICX_BASE={base}",
            *(o.replace("{base}", base) for o in options), IMAGE, *args]  # fmt: skip


def suivre(*args: str, options: tuple[str, ...] = ()) -> bool:
    """Lance l'outil et traduit ce qu'il dit."""
    p = subprocess.Popen(outil(*args, options=options), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         text=True)  # fmt: skip
    detail = False
    for ligne in p.stdout:
        ligne = ligne.rstrip()
        if ligne.startswith("détail:"):
            print(f"\r   {ligne[7:]}          ", end="", flush=True)
            detail = True
            continue
        if detail:
            print()
            detail = False
        print({
            "étape:programmes": "Construction des programmes, de 10 minutes à une heure. Vous pouvez laisser tourner.",
            "étape:services": "Démarrage des services, quelques minutes.",
        }.get(ligne, ligne), flush=True)  # fmt: skip
    if detail:
        print()
    return p.wait() == 0


def demander(question: str, forme: str, conseil: str) -> str:
    while True:
        reponse = input(f"{question} : ").strip()
        if re.fullmatch(forme, reponse):
            return reponse
        print(f"   {conseil}")


def oui(question: str, defaut: bool) -> bool:
    reponse = input(f"{question} [{'O/n' if defaut else 'o/N'}] ").strip().lower()
    return reponse[0] in "oy" if reponse else defaut


def verifier() -> None:
    bases = docker("volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={PROJET}")
    if bases.stdout.strip() and not existe("volume", VOLUME):
        sys.exit("Des données de FORENSIC-X existent déjà, venues d'une installation faite autrement.\n"
                 "Relancez-la depuis son dossier : en installer une autre les rendrait illisibles.")  # fmt: skip
    if not bases.stdout.strip():
        # Mieux vaut le savoir avant une heure de construction.
        essai = docker("run", "--rm", "-p", "127.0.0.1:8443:8443", "--entrypoint", "true", IMAGE)
        if essai.returncode:
            sys.exit(f"Le port 8443 est déjà pris, et FORENSIC-X en a besoin. Fermez l'autre programme, puis relancez.\n{essai.stderr}")  # fmt: skip
    memoire = int(reussir("info", "-f", "{{.MemTotal}}", sinon="Docker ne répond pas."))
    if memoire < 7.5e9:
        print(f"Attention : Docker dispose de {memoire / 1e9:.1f} Go de mémoire. Il en faut 8 pour analyser.\n"
              "Avec Docker Desktop : Settings > Resources, puis relancez cette commande.")  # fmt: skip
        if not oui("Continuer quand même ?", False):
            sys.exit(1)


def installer() -> None:
    if existe("volume", VOLUME) and dans_le_volume("test", "-e", FINIE):
        print("FORENSIC-X est déjà installé.")
        relancer()
        return
    verifier()
    print("\nInstallation de FORENSIC-X. Prévoyez 30 Go libres. Internet ne sert que maintenant.\n"
          "\nVotre compte :")  # fmt: skip
    compte = {
        "identifiant": demander("Identifiant (par exemple awa)", r"[a-z0-9][a-z0-9._-]{2,39}",
                                "De 3 à 40 caractères : minuscules sans accent, chiffres, point ou tiret."),
        "prenom": demander("Prénom", r"[^-\W_].{0,79}", "Donnez un prénom."),
        "nom": demander("Nom", r"[^-\W_].{0,79}", "Donnez un nom."),
        "courriel": demander("Courriel", r"[^@\s-][^@\s]*@[^@\s]+\.[^@\s]+", "Vérifiez l'adresse."),
        "roles": ROLES,
    }  # fmt: skip
    tables = oui("Voulez-vous analyser la mémoire de PC Windows ? 800 Mo de plus.", False)
    print()
    docker("rm", "-f", OUTIL)
    docker("tag", IMAGE, OUTIL)  # le nom qu'attend l'application de bureau, si elle est installée un jour
    reussir("volume", "create", VOLUME, sinon="Docker n'a pas pu créer le volume.")
    if not existe("container", GARDE):
        # Les services montent des dossiers du volume : sans ce conteneur, jamais lancé, Docker le croirait inutilisé.
        reussir("create", "--name", GARDE, "-v", f"{VOLUME}:/installation", IMAGE,
                sinon="Docker n'a pas pu protéger le volume.")  # fmt: skip
    if not suivre("installer", options=("--name", OUTIL)):
        sys.exit("\nL'installation s'est arrêtée. Relancez la même commande : elle reprend où elle en était.")
    if tables:
        symboles()
    fini = subprocess.run(outil("compte"), input=json.dumps(compte), text=True, stdout=subprocess.PIPE,
                          check=False)  # fmt: skip
    provisoire = re.search(r"^provisoire:(.+)$", fini.stdout, re.MULTILINE)
    if fini.returncode or not provisoire:
        sys.exit("\nVotre compte n'a pas pu être créé. Relancez la même commande.")
    cles = copier_cles()
    dans_le_volume("touch", FINIE)
    print(f"""
FORENSIC-X est installé.

   Adresse       {ADRESSE}
   Identifiant   {compte["identifiant"]}
   Mot de passe  {provisoire[1]}   (provisoire, montré une seule fois)

Le navigateur dit que la connexion n'est pas privée : le certificat a été créé sur cette machine, vous pouvez continuer.
Ayez votre téléphone, avec une application de codes comme Google Authenticator.

Vos clés sont dans ce dossier : {cles}. Gardez-en une copie ailleurs : sans elles, une panne rend les preuves illisibles.""")


def dans_le_volume(*commande: str) -> bool:
    return docker("run", "--rm", "-v", f"{VOLUME}:/installation", "--entrypoint", commande[0], IMAGE,
                  *commande[1:]).returncode == 0  # fmt: skip


def copier_cles() -> str:
    lues = subprocess.run(outil("cles"), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, check=True).stdout
    nouvelle = ICI / ".cles-en-cours"
    nouvelle.unlink(missing_ok=True)
    with os.fdopen(os.open(nouvelle, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(lues)
    with tarfile.open(nouvelle) as t:
        t.getmember("prive/cles/coffre.cle")
    cible = ICI / "forensicx-cles.tar"
    if cible.exists() and cible.read_bytes() != lues:
        # Peut-être les seules clés d'une autre installation : jamais remplacées.
        cible = ICI / f"forensicx-cles-{datetime.now().astimezone():%Y%m%d-%H%M%S}.tar"
    nouvelle.replace(cible)
    dossier = ICI.stat()
    os.chown(cible, dossier.st_uid, dossier.st_gid)
    return cible.name


def symboles() -> None:
    print("Tables de Windows.")
    if not suivre("symboles"):
        print(f"Elles n'ont pas pu être téléchargées. Tout marche, sauf l'analyse de la mémoire. Plus tard : {COMMANDE} symboles")


def relancer() -> None:
    if not suivre("compose", "up", "-d", "--no-build", "--quiet-pull", "--wait",
                  options=("-w", "{base}/forensic-x/deploiement", "--entrypoint", "docker")):  # fmt: skip
        sys.exit("FORENSIC-X n'a pas pu démarrer.")
    print(f"FORENSIC-X est prêt : {ADRESSE}")


def arreter() -> None:
    actifs = docker("ps", "-q", "--filter", f"label=com.docker.compose.project={PROJET}").stdout.split()
    if actifs:
        reussir("stop", *actifs, sinon="Arrêt incomplet.")
    print("FORENSIC-X est arrêté. Rien n'est effacé.")


def transmettre(*args: str) -> None:
    support = Path("/support")
    if args[:2] == ("sauvegarde", "creer") and support.is_dir() and not any(support.iterdir()):
        os.chown(support, 1000, 1000)  # sous Linux, l'outil n'écrit que dans ses propres dossiers
    # Les dossiers donnés par -v à ce conteneur passent à l'outil, qui est lancé à côté et non dedans.
    os.execvp("docker", outil(*args, options=("-t", "--volumes-from", socket.gethostname())
                              if args[0] == "sauvegarde" and sys.stdin.isatty()
                              else ("--volumes-from", socket.gethostname())))  # fmt: skip


def principal(args: list[str]) -> None:
    if docker("info").returncode:
        sys.exit("Docker ne répond pas. Ouvrez Docker Desktop, attendez qu'il soit prêt, puis relancez.")
    actions = {"arreter": arreter, "relancer": relancer, "symboles": symboles,
               "cles": lambda: print(f"Clés copiées : {copier_cles()}")}  # fmt: skip
    if not args:
        installer()
    elif args[0] in actions and len(args) == 1:
        actions[args[0]]()
    elif args[0] in ("gerer", "sauvegarde") and len(args) > 1:
        transmettre(*args)
    else:
        sys.exit(AIDE)


if __name__ == "__main__":
    try:
        principal(sys.argv[1:])
    except (EOFError, KeyboardInterrupt):
        sys.exit("\nArrêté. La même commande reprend.")
