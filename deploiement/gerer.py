#!/usr/bin/env python3
"""Installation et comptes de FORENSIC-X. À lancer sur le serveur, sans sudo."""

import argparse
import getpass
import json
import lzma
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ICI = Path(__file__).resolve().parent
PRIVE = ICI / "prive"
MOTS_DE_PASSE = PRIVE / "mots-de-passe"
SECRETS = (
    "base_registre_admin", "base_registre_service", "base_comptes", "comptes_admin", "base_noyau",
    "noyau", "administration", "administration_comptes",
)  # fmt: skip
# L'outil de Volatility, qui demande par défaut la table sans chiffrement.
CONVERTIR = """import runpy
from volatility3.framework import constants
constants.SYMBOL_SERVER_URL = "https://msdl.microsoft.com/download/symbols"
runpy.run_module("volatility3.framework.symbols.windows.pdbconv", run_name="__main__")"""
ADMINISTRATEUR = "administrateur"
ROLES = ("gardien", "analyste", "responsable", "auditeur", ADMINISTRATEUR)
CLIENT_ADMINISTRATION = "forensicx-administration"
CLE_GEMINI = PRIVE / "gemini.cle"
# Les modèles que connaît noyau/src/forensicx_noyau/fournisseurs.py. Le premier est choisi d'office.
MODELES_IA = ("gemini-3.8-flash", "gemini-3.5-flash-lite")
# Ce que le service d'administration peut faire dans Keycloak, et rien d'autre.
DROITS_ADMINISTRATION = (
    "manage-users", "view-users", "view-clients", "view-events", "view-realm",
)  # fmt: skip


def commande_docker() -> list[str]:
    return ["docker"] if os.access("/var/run/docker.sock", os.W_OK) else ["sudo", "docker"]


def docker(*args: str, entree: str | None = None, capture: bool = False) -> str:
    fini = subprocess.run([*commande_docker(), *args], cwd=ICI, input=entree, text=True,  # noqa: S603
                          stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.PIPE if capture else None)  # fmt: skip
    if fini.returncode:
        sys.exit(f"Échec : docker {' '.join(args[:3])}\n{fini.stderr or ''}")
    return fini.stdout or ""


def completer(dossiers: dict[str, Path]) -> None:
    """Crée ce qui manque, sans jamais remplacer un dossier ni un mot de passe."""
    echanges = [
        dossiers["FORENSICX_ANALYSES"] / moteur / d
        for moteur in (
            "volatility",
            "hayabusa",
            "plaso",
            "zeek",
            "suricata",
            "sleuthkit",
            "web",
            "programme",
            "extraction",
        )  # fmt: skip
        for d in ("demandes", "resultats")
    ]
    echanges.append(dossiers["FORENSICX_ANALYSES"] / "volatility" / "index")
    for dossier in (PRIVE, *dossiers.values(), *echanges):
        dossier.mkdir(mode=0o700, parents=True, exist_ok=True)
    MOTS_DE_PASSE.mkdir(mode=0o700, exist_ok=True)
    for nom in SECRETS:
        fichier = MOTS_DE_PASSE / nom
        if not fichier.exists():
            fichier.write_text(secrets.token_urlsafe(32))
        # Chaque service le lit sous son propre compte ; prive/ reste fermé aux autres.
        fichier.chmod(0o444)


def lire_reglages() -> tuple[str, dict[str, str]]:
    if not (ICI / ".env").exists():
        sys.exit("Rien n'est installé ici : lancez d'abord ./gerer.py preparer.")
    texte = (ICI / ".env").read_text()
    return texte, dict(ligne.split("=", 1) for ligne in texte.splitlines() if "=" in ligne)


def ajouter_symboles(a: argparse.Namespace) -> None:
    """Seule commande qui utilise Internet. Le conteneur lancé ici ne voit aucune preuve."""
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.]*", a.nom) or not (
        table := re.fullmatch(r"([0-9A-F]{32})-([0-9A-F]{1,8})", a.table.upper())
    ):
        sys.exit("Recopiez le nom et la table tels que l'analyse les donne.")
    dossier = Path(lire_reglages()[1]["FORENSICX_SYMBOLES"]).resolve() / "windows" / a.nom
    fichier = f"{a.table.upper()}.json.xz"
    if (dossier / fichier).exists():
        sys.exit("Cette table est déjà installée.")
    dossier.mkdir(mode=0o700, parents=True, exist_ok=True)
    image = docker("compose", "config", "--images", "moteur-volatility", capture=True).split()[0]
    # Hors du dossier que lit le moteur : il ne doit pas voir une table à moitié écrite.
    with tempfile.TemporaryDirectory(dir=dossier.parents[2]) as attente:
        docker("run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "--read-only",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "4g",
               "--tmpfs", "/tmp:size=1g", "-w", "/tmp", "-v", f"{attente}:/sortie", image,  # noqa: S108
               "python3", "-c", CONVERTIR,
               "-p", a.nom, "-g", "".join(table.groups()), "-o", f"/sortie/{fichier}")  # fmt: skip
        obtenue = Path(attente) / fichier
        if not obtenue.exists() or not obtenue.stat().st_size:
            sys.exit("Microsoft ne fournit pas cette table, ou Internet est coupé.")
        with lzma.open(obtenue) as f:
            pdb = json.load(f)["metadata"]["windows"]["pdb"]
        if [pdb["GUID"], str(pdb["age"])] != list(table.groups()):
            sys.exit("La table reçue concerne une autre version de Windows : elle est écartée.")
        obtenue.rename(dossier / fichier)
    print(f"Table installée : {dossier / fichier}\nRelancez l'analyse dans FORENSIC-X.")


def mettre_a_jour(_: argparse.Namespace) -> None:
    texte, reglages = lire_reglages()
    donnees = Path(reglages["FORENSICX_COPIES"]).parent
    dossiers = {
        "FORENSICX_ANALYSES": Path(reglages.get("FORENSICX_ANALYSES", donnees / "analyses")),
        "FORENSICX_SYMBOLES": Path(reglages.get("FORENSICX_SYMBOLES", donnees / "symboles")),
    }
    completer(dossiers)
    ajouts = "".join(f"{nom}={d}\n" for nom, d in dossiers.items() if nom not in reglages)
    if ajouts:
        (ICI / ".env").write_text(texte.rstrip("\n") + "\n" + ajouts)
    print("Réglages à jour. Copiez de nouveau prive/ hors du PC, puis lancez :\n"
          "sudo docker compose up -d --build --wait")  # fmt: skip


def regler_ia(reglages: dict[str, str]) -> None:
    """Remplace tous les réglages de l'assistant ; sans réglage, il est absent."""
    texte, _ = lire_reglages()
    gardees = [x for x in texte.splitlines()
               if not x.startswith(("COMPOSE_PROFILES=", "FORENSICX_IA_"))]  # fmt: skip
    gardees += [f"{k}={v}" for k, v in reglages.items()]
    (ICI / ".env").write_text("\n".join(gardees) + "\n")


def montant(saisie: str) -> float:
    valeur = float(saisie.replace(",", "."))
    if not 0 < valeur <= 1000:
        raise argparse.ArgumentTypeError("entre 0 et 1000 dollars")
    return valeur


def activer_ia(a: argparse.Namespace) -> None:
    lire_reglages()
    if not CLE_GEMINI.exists():
        # Jamais en argument : elle resterait dans l'historique des commandes.
        cle = getpass.getpass("Clé de l'API Gemini (elle ne s'affiche pas) : ").strip()
        if not re.fullmatch(r"[\x21-\x7e]{20,200}", cle):
            sys.exit("Cette clé n'a pas la forme attendue.")
        with open(os.open(CLE_GEMINI, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(cle)
    regler_ia({
        "COMPOSE_PROFILES": "ia", "FORENSICX_IA_MODELE": a.modele,
        "FORENSICX_IA_PLAFOND": f"{a.plafond:.2f}",
    })  # fmt: skip
    print(f"Assistant prêt : {a.modele}, au plus {a.plafond:.2f} $ par mois au prix payant.\n"
          "Il ne sert que dans les affaires ouvertes comme essais. Avec une clé gratuite, Google"
          " peut lire et réutiliser ce qui est envoyé : données publiques ou fictives seulement.\n"
          "Lancez : sudo docker compose up -d --build --wait\n"
          "Le responsable doit ensuite l'autoriser dans chaque affaire.")  # fmt: skip


def desactiver_ia(_: argparse.Namespace) -> None:
    lire_reglages()
    docker("compose", "--profile", "ia", "rm", "--stop", "--force", "passeur")
    regler_ia({})
    CLE_GEMINI.unlink(missing_ok=True)
    print("Plus rien ne peut partir vers Gemini, et la clé est effacée d'ici. Supprimez-la aussi"
          " chez Google.\nPour retirer l'assistant des écrans :"
          "\nsudo docker compose up -d --wait")  # fmt: skip


def preparer(a: argparse.Namespace) -> None:
    if os.getuid() == 0:
        sys.exit("Lancez cette commande avec votre compte, sans sudo.")
    donnees = a.donnees.resolve()
    dossiers = {
        "FORENSICX_COFFRE": donnees / "coffre",
        "FORENSICX_COPIES": donnees / "copies",
        "FORENSICX_ANALYSES": donnees / "analyses",
        "FORENSICX_SYMBOLES": donnees / "symboles",
        "FORENSICX_SCELLES": (a.scelles or donnees / "scelles").resolve(),
    }
    if any(set(str(d)) & set("\n:$'\"#") for d in dossiers.values()):
        sys.exit("Choisissez des dossiers sans caractère spécial.")
    reglages = {
        "FORENSICX_HOTE": a.hote,
        "FORENSICX_URL": f"https://{a.hote}:8443",
        "FORENSICX_ECOUTE": a.ecoute,
        "FORENSICX_UID": os.getuid(),
        "FORENSICX_GID": os.getgid(),
        **dossiers,
    }
    if (ICI / ".env").exists():
        sys.exit("Déjà préparé : les clés et les réglages existants ne sont jamais remplacés.")

    completer(dossiers)
    if not (PRIVE / "cles").exists():
        docker("build", "-q", "-t", "forensicx-registre", "../registre")
        docker("run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
               "-v", f"{PRIVE}:/prive", "forensicx-registre",
               "forensicx-registre", "creer-cles", "/prive/cles")  # fmt: skip
    (ICI / ".env").write_text("".join(f"{k}={v}\n" for k, v in reglages.items()))
    print(
        f"Prêt. Copiez {PRIVE} en entier sur un support gardé hors du PC. Sans ce dossier, aucune"
        " preuve n'est lisible et aucune sauvegarde n'est utilisable.\n"
        "Lancement : sudo docker compose up -d --build --wait"
    )
    if a.scelles is None:
        print("Attention : les scellés sont sur le même disque que le registre. Pour une affaire"
              " réelle, indiquez --scelles sur un support externe.")  # fmt: skip


def keycloak(*args: str, corps: dict | None = None) -> str:
    """Le mot de passe d'administration est lu dans le conteneur, jamais passé en argument."""
    script = (
        'KC_CLI_PASSWORD="$(cat /run/secrets/comptes_admin)" $K config credentials --config $C'
        " --server http://localhost:8080 --realm master --user administration >/tmp/kcadm.log 2>&1"
        ' || { cat /tmp/kcadm.log >&2; exit 1; }; $K "$@" --config $C -r forensicx'
    )
    return docker("compose", "exec", "-T", "-e", "K=/opt/keycloak/bin/kcadm.sh",
                  "-e", "C=/tmp/kcadm.config", "comptes", "bash", "-c", script, "--", *args,
                  entree=json.dumps(corps) if corps else "", capture=True)  # fmt: skip


def trouver(identifiant: str) -> str:
    trouves = json.loads(
        keycloak("get", "users", "-q", f"username={identifiant}", "-q", "exact=true")
    )
    if not trouves:
        sys.exit(f"Compte inconnu : {identifiant}")
    return trouves[0]["id"]


def provisoire() -> dict:
    return {"type": "password", "value": secrets.token_urlsafe(12), "temporary": True}


def relier_administration(_: argparse.Namespace | None = None) -> None:
    """Donne au service d'administration son accès à Keycloak. Peut être relancé sans risque."""
    if ADMINISTRATEUR not in {r["name"] for r in json.loads(keycloak("get", "roles"))}:
        keycloak("create", "roles", "-f", "-", corps={
            "name": ADMINISTRATEUR,
            "description": "Gère les comptes et surveille le système, sans ouvrir d'affaire",
        })  # fmt: skip
    client = {
        "clientId": CLIENT_ADMINISTRATION,
        "name": "Service d'administration FORENSIC-X",
        "secret": (MOTS_DE_PASSE / "administration_comptes").read_text().strip(),
        "publicClient": False,
        "serviceAccountsEnabled": True,
        "standardFlowEnabled": False,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
    }
    existants = json.loads(keycloak("get", "clients", "-q", f"clientId={CLIENT_ADMINISTRATION}"))
    if existants:
        keycloak("update", f"clients/{existants[0]['id']}", "-m", "-f", "-", corps=client)
    else:
        # Sans « kc-admin-api », Keycloak refuse le jeton. Ne se règle qu'à la création.
        portees = {"defaultClientScopes": ["basic", "kc-admin-api", "roles"]}
        keycloak("create", "clients", "-f", "-", corps=client | portees)
    droits = [x for d in DROITS_ADMINISTRATION for x in ("--rolename", d)]
    keycloak("add-roles", "--uusername", f"service-account-{CLIENT_ADMINISTRATION}",
             "--cclientid", "realm-management", *droits)  # fmt: skip


def creer_compte(a: argparse.Namespace) -> None:
    if ADMINISTRATEUR in a.roles:
        if len(set(a.roles)) > 1:
            sys.exit("Un compte administrateur n'a aucun autre rôle : créez deux comptes.")
        relier_administration()
    mot_de_passe = provisoire()
    keycloak("create", "users", "-f", "-", corps={
        "username": a.identifiant, "firstName": a.prenom, "lastName": a.nom, "email": a.courriel,
        "enabled": True, "credentials": [mot_de_passe],
    })  # fmt: skip
    roles = [x for r in a.roles for x in ("--rolename", r)]
    keycloak("add-roles", "--uusername", a.identifiant, *roles)
    print(f"{a.identifiant} : mot de passe provisoire {mot_de_passe['value']}")


def lister_comptes(_: argparse.Namespace) -> None:
    for u in json.loads(keycloak("get", "users", "-q", "max=1000")):
        roles = json.loads(keycloak("get", f"users/{u['id']}/role-mappings/realm"))
        noms = ", ".join(r["name"] for r in roles if r["name"] in ROLES) or "aucun rôle"
        etat = "" if u["enabled"] else " (désactivé)"
        print(f"{u['username']}{etat} : {u.get('firstName')} {u.get('lastName')}, {noms}")


def desactiver_compte(a: argparse.Namespace) -> None:
    identifiant = trouver(a.identifiant)
    keycloak("update", f"users/{identifiant}", "-s", "enabled=false")
    keycloak("create", f"users/{identifiant}/logout", "-f", "-", corps={"id": identifiant})
    print(f"{a.identifiant} est désactivé. Son dernier jeton expire au plus tard dans 5 minutes.")


def reinitialiser_compte(a: argparse.Namespace) -> None:
    identifiant = trouver(a.identifiant)
    mot_de_passe = provisoire()
    keycloak("update", f"users/{identifiant}/reset-password", "-n", "-f", "-", corps=mot_de_passe)
    for c in json.loads(keycloak("get", f"users/{identifiant}/credentials")):
        if c["type"] == "otp":
            keycloak("delete", f"users/{identifiant}/credentials/{c['id']}")
    keycloak("create", f"users/{identifiant}/logout", "-f", "-", corps={"id": identifiant})
    print(f"{a.identifiant} : mot de passe provisoire {mot_de_passe['value']}")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    s = p.add_subparsers(required=True)
    c = s.add_parser("preparer", help="créer les clés, les mots de passe et les dossiers")
    c.add_argument("--donnees", type=Path, default=ICI / "donnees")
    c.add_argument("--scelles", type=Path, help="dossier d'un support externe")
    c.add_argument("--hote", default="localhost", help="nom tapé dans le navigateur")
    c.add_argument("--ecoute", default="127.0.0.1", help="adresse où le service est ouvert")
    c.set_defaults(action=preparer)
    c = s.add_parser("mettre-a-jour", help="après git pull : créer les réglages qui manquent")
    c.set_defaults(action=mettre_a_jour)
    c = s.add_parser("ajouter-symboles", help="télécharger la table d'une version de Windows")
    c.add_argument("nom", help="par exemple ntkrnlmp.pdb")
    c.add_argument("table", help="identifiant donné par l'analyse")
    c.set_defaults(action=ajouter_symboles)
    c = s.add_parser("activer-ia", help="permettre le résumé par Gemini, affaire par affaire")
    c.add_argument("--plafond", type=montant, default=1.0, help="dollars par mois, au plus")
    c.add_argument("--modele", choices=MODELES_IA, default=MODELES_IA[0])
    c.set_defaults(action=activer_ia)
    s.add_parser("desactiver-ia", help="couper l'accès à Gemini et effacer la clé").set_defaults(
        action=desactiver_ia
    )
    c = s.add_parser("creer-compte")
    c.add_argument("identifiant")
    c.add_argument("prenom")
    c.add_argument("nom")
    c.add_argument("courriel")
    c.add_argument("roles", nargs="+", choices=ROLES)
    c.set_defaults(action=creer_compte)
    s.add_parser(
        "relier-administration", help="rendre au service d'administration son accès aux comptes"
    ).set_defaults(action=relier_administration)
    s.add_parser("lister-comptes").set_defaults(action=lister_comptes)
    for nom, action, aide in (
        ("desactiver-compte", desactiver_compte, "fermer l'accès, sans effacer l'historique"),
        ("reinitialiser-compte", reinitialiser_compte, "nouveau mot de passe et nouveau code"),
    ):
        c = s.add_parser(nom, help=aide)
        c.add_argument("identifiant")
        c.set_defaults(action=action)
    a = p.parse_args()
    if shutil.which("docker") is None:
        sys.exit("Docker est introuvable sur cette machine.")
    a.action(a)


if __name__ == "__main__":
    main()
