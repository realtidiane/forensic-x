#!/usr/bin/env python3
"""Sauvegarde et restauration de FORENSIC-X. À lancer sur le serveur, sans sudo.

Le support doit être chiffré : les originaux le sont déjà, mais pas les noms des affaires, des
personnes et des fichiers. Les clés ne sont jamais copiées avec les sauvegardes.
"""

import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from gerer import ICI, PRIVE, commande_docker, docker

INSTALLEUR = "FORENSICX_BASE" in os.environ
BASES = {
    "registre": ("base-registre", "postgres"),
    "comptes": ("base-comptes", "comptes"),
    "noyau": ("base-noyau", "noyau"),
}
OUTILS = (
    "volatility",
    "hayabusa",
    "plaso",
    "zeek",
    "suricata",
    "sleuthkit",
    "web",
    "programme",
    "documents",
    "extraction",
)
# Tout ce qui peut écrire dans une base ou dans un résultat.
ECRIVAINS = ("registre", "comptes", "noyau", *(f"moteur-{outil}" for outil in OUTILS))
BLOC = 4 * 1024 * 1024
# Lancé dans l'image du registre. Réussit si la clé installée ici a signé un des scellés reçus.
MEMES_CLES = """import base64, json, os, sys
from pathlib import Path
from forensicx_registre import cles, scelles
cle = cles.lire_cle_scelle(Path(os.environ["FORENSICX_CLE_SCELLE"])).public_key()
for s in json.load(sys.stdin):
    try:
        cle.verify(base64.b64decode(s["signature"]),
                   scelles._message(s["sequence"], s["empreinte"], s["cree_le"]))
        sys.exit(0)
    except Exception:
        pass
sys.exit(3)"""


def reglages() -> dict[str, str]:
    try:
        lignes = (ICI / ".env").read_text().splitlines()
    except FileNotFoundError:
        sys.exit("Rien n'est installé ici : lancez d'abord ./gerer.py preparer.")
    return dict(ligne.split("=", 1) for ligne in lignes)


def empreinte(chemin: Path) -> str:
    calcul = hashlib.sha256()
    with chemin.open("rb") as f:
        # Relit le support, et non la mémoire du système.
        os.posix_fadvise(f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
        while bloc := f.read(BLOC):
            calcul.update(bloc)
    return calcul.hexdigest()


def synchroniser(dossier: Path) -> None:
    fd = os.open(dossier, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def copier(source: Path, cible: Path) -> str:
    """Copie puis relit. La cible n'apparaît sous son nom que si elle est complète."""
    partiel = cible.with_name(cible.name + ".partiel")
    partiel.unlink(missing_ok=True)
    calcul = hashlib.sha256()
    with source.open("rb") as lecture, partiel.open("xb") as ecriture:
        while bloc := lecture.read(BLOC):
            calcul.update(bloc)
            ecriture.write(bloc)
        ecriture.flush()
        os.fsync(ecriture.fileno())
    if empreinte(partiel) != calcul.hexdigest():
        partiel.unlink()
        sys.exit(f"La relecture de {cible.name} diffère : support de sauvegarde défectueux ?")
    partiel.chmod(0o400)
    partiel.rename(cible)
    synchroniser(cible.parent)
    return calcul.hexdigest()


def copier_resultats(source: Path, cible: Path) -> None:
    """Résultats des analyses finies. Un moteur a pu y mettre des liens : ils ne sont pas suivis."""
    for resultat in source.glob("*/resultats/*"):
        arrivee = cible / resultat.relative_to(source)
        if (
            arrivee.exists()
            or resultat.is_symlink()
            or resultat.suffix == ".partiel"
            or not (resultat / "manifeste.json").is_file()
        ):
            continue
        partiel = arrivee.with_name(arrivee.name + ".partiel")
        for dossier, _, fichiers in resultat.walk():
            copie = partiel / dossier.relative_to(resultat)
            copie.mkdir(mode=0o700, parents=True, exist_ok=True)
            for nom in fichiers:
                if stat.S_ISREG((dossier / nom).lstat().st_mode) and not (copie / nom).exists():
                    copier(dossier / nom, copie / nom)
        partiel.rename(arrivee)
        synchroniser(arrivee.parent)


def controler(*options: str) -> int:
    """Lance le contrôle du registre. Renvoie 0 sans anomalie, 2 sinon."""
    script = 'PGPASSWORD="$(cat /run/secrets/base_registre_service)" exec forensicx-registre "$@"'
    fini = subprocess.run(  # noqa: S603
        [*commande_docker(), "compose", "exec", "-T", "registre", "sh", "-c", script, "--",
         "controler", *options], cwd=ICI)  # fmt: skip
    if fini.returncode not in (0, 2):
        sys.exit("Le contrôle du registre n'a pas pu se terminer.")
    return fini.returncode


def exporter_base(nom: str, cible: Path) -> None:
    service, compte = BASES[nom]
    with cible.open("xb") as f:
        subprocess.run(  # noqa: S603
            [*commande_docker(), "compose", "exec", "-T", service,
             "pg_dump", "-U", compte, "-Fc", nom],
            cwd=ICI, stdout=f, check=True)  # fmt: skip
        f.flush()
        os.fsync(f.fileno())


def manifestes(support: Path) -> list[Path]:
    return sorted(support.glob("etats/*/manifeste.json"))


def inventorier(bases: Iterable[str], analyses: Path) -> dict:
    """Nombre de lignes et empreinte de chaque table et de chaque dossier de résultats.

    À prendre services arrêtés. L'ordre des lignes ne compte pas : une restauration peut le changer.
    """
    tables = {}
    for base in bases:
        service, compte = BASES[base]
        noms = sql(
            service, compte, base,
            "SELECT format('%I.%I', schemaname, tablename) FROM pg_tables"
            " WHERE schemaname NOT IN ('pg_catalog', 'information_schema') ORDER BY 1",
        ).splitlines()  # fmt: skip
        for nom in noms:
            tables[f"{base} {nom}"] = sql(
                service, compte, base,
                "SELECT count(*) || ' ' || coalesce(sum(hashtextextended(t::text, 0)), 0)"  # noqa: S608
                f" FROM {nom} t",
            )  # fmt: skip
    resultats = {}
    for manifeste in sorted(analyses.glob("*/resultats/*/manifeste.json")):
        dossier, calcul = manifeste.parent, hashlib.sha256()
        for f in sorted(p for p in dossier.rglob("*") if stat.S_ISREG(p.lstat().st_mode)):
            calcul.update(f"{f.relative_to(dossier)}\0{empreinte(f)}\n".encode("utf-8", "replace"))
        resultats[str(dossier.relative_to(analyses))] = calcul.hexdigest()
    return {"tables": tables, "resultats": resultats}


def comparer(attendu: dict, obtenu: dict) -> list[str]:
    """Ce qui a changé entre l'ancien serveur et celui-ci. Vide si tout est identique."""
    return [
        f"{genre} {nom} : {attendu[genre].get(nom, 'absent')} avant,"
        f" {obtenu[genre].get(nom, 'absent')} ici"
        for genre in ("tables", "resultats")
        for nom in sorted(attendu[genre].keys() | obtenu[genre].keys())
        if attendu[genre].get(nom) != obtenu[genre].get(nom)
    ]


def arreter_pour_migrer() -> None:
    """Plus rien ne doit s'écrire ici : l'ancien et le nouveau serveur divergeraient."""
    # La passerelle d'abord : aucune demande ne peut arriver entre la question et l'arrêt.
    docker("compose", "stop", "passerelle")
    en_cours = (
        "SELECT count(*) FROM noyau.analyse WHERE finie_le IS NULL OR fin_inscrite_le IS NULL"
    )
    if sql("base-noyau", "noyau", "noyau", en_cours) != "0":
        docker("compose", "up", "-d", "--wait", "passerelle")
        sys.exit("Une analyse est en cours ou en attente. Laissez-la finir, puis recommencez.")
    docker("compose", "stop", *ECRIVAINS)


def creer(a: argparse.Namespace) -> int:
    e = reglages()
    support = a.support.resolve()
    if not support.is_dir():
        sys.exit(f"Support introuvable : {support}. Est-il branché ?")
    coffre = Path(e["FORENSICX_COFFRE"]) / "originaux"
    if support.stat().st_dev == coffre.stat().st_dev:
        print("Attention : la sauvegarde est sur le même disque que le coffre.", file=sys.stderr)
    for nom in ("etats", "originaux", "scelles"):
        (support / nom).mkdir(mode=0o700, exist_ok=True)

    anomalies = controler(*(["--complet"] if a.migration else []))
    if a.migration:
        if anomalies:
            sys.exit("Le contrôle a trouvé des anomalies : à régler avant de migrer.")
        arreter_pour_migrer()
        a.complet = True
    nom = f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}"
    partiel = support / "etats" / f"{nom}.partiel"
    partiel.mkdir(mode=0o700)
    # Les scellés avant la base : un scellé plus récent qu'elle passerait pour un recul.
    for source in Path(e["FORENSICX_SCELLES"]).glob("scelle-*.json"):
        if not (support / "scelles" / source.name).exists():
            copier(source, support / "scelles" / source.name)
    copier_resultats(Path(e["FORENSICX_ANALYSES"]), support / "analyses")
    # La base avant les originaux : tout original qu'elle cite est déjà dans le coffre.
    for base in BASES:
        exporter_base(base, partiel / f"{base}.dump")

    precedents = manifestes(support)
    connus = json.loads(precedents[-1].read_text())["originaux"] if precedents else {}
    originaux, ajoutes = {}, 0
    for source in sorted(coffre.glob("*.fxc")):
        cible = support / "originaux" / source.name
        if cible.exists() and cible.stat().st_size == source.stat().st_size:
            originaux[source.name] = connus.get(source.name) or empreinte(cible)
            if a.complet and not (empreinte(cible) == empreinte(source) == originaux[source.name]):
                sys.exit(f"{source.name} diffère entre le coffre et la sauvegarde.")
        elif cible.exists():
            sys.exit(f"{source.name} n'a pas la même taille dans la sauvegarde. Rien n'est écrasé.")
        else:
            originaux[source.name] = copier(source, cible)
            ajoutes += 1

    manifeste = {
        "cree_le": datetime.now(UTC).isoformat(timespec="seconds"),
        "bases": {b: empreinte(partiel / f"{b}.dump") for b in BASES},
        "originaux": originaux,
    }
    if a.migration:
        manifeste["inventaire"] = inventorier(BASES, Path(e["FORENSICX_ANALYSES"]))
    with (partiel / "manifeste.json").open("x") as f:
        json.dump(manifeste, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    synchroniser(partiel)
    partiel.rename(partiel.with_suffix(""))
    synchroniser(support / "etats")
    print(f"Sauvegarde {nom} : {len(originaux)} originaux, dont {ajoutes} nouveaux.")
    # L'application Windows installe dans un volume Docker : ce chemin n'y dirait rien à personne.
    ou = "la copie des clés faite à l'installation" if INSTALLEUR else f"une copie de {PRIVE}"
    print(f"Les clés n'y sont pas. Vérifiez que vous gardez ailleurs {ou}.")
    if a.migration:
        print(
            "Ce serveur reste arrêté : ne le relancez que si vous renoncez à migrer"
            " (docker compose up -d). Gardez-le intact jusqu'à la fin du contrôle sur le nouveau."
        )
    if anomalies:
        print("Le contrôle a trouvé des anomalies avant la sauvegarde.", file=sys.stderr)
    return anomalies


def sql(service: str, compte: str, base: str, requete: str) -> str:
    return docker("compose", "exec", "-T", service, "psql", "-U", compte, "-d", base,
                  "-v", "ON_ERROR_STOP=1", "-Atc", requete, capture=True).strip()  # fmt: skip


def exiger_memes_cles(dossier: Path) -> None:
    """Sans les clés d'origine, tout paraîtrait restauré et aucune preuve ne serait lisible."""
    recus = []
    for fichier in dossier.glob("scelle-*.json"):
        try:
            recus.append(json.loads(fichier.read_text()))
        except (OSError, ValueError):
            continue  # Abîmé : le contrôle final le dira.
    if not recus:
        print(
            "Aucun scellé dans la sauvegarde : ses clés n'ont pas pu être comparées à celles d'ici."
        )
        return
    fini = subprocess.run(  # noqa: S603
        [*commande_docker(), "compose", "run", "--rm", "-T", "--no-deps", "registre",
         "python3", "-c", MEMES_CLES],
        cwd=ICI, input=json.dumps(recus), text=True)  # fmt: skip
    if fini.returncode == 3:
        sys.exit(
            "Les clés installées ici ne sont pas celles de cette sauvegarde : aucune preuve ne"
            " serait lisible. Rien n'a été restauré. Réinstallez en reprenant votre copie des clés."
        )
    if fini.returncode:
        sys.exit("Les clés n'ont pas pu être comparées à la sauvegarde. Rien n'a été restauré.")


def restaurer(a: argparse.Namespace) -> int:
    e = reglages()
    support = a.support.resolve()
    etats = {m.parent.name: m for m in manifestes(support)}
    if not etats:
        sys.exit(f"Aucune sauvegarde complète dans {support}.")
    nom = a.etat or max(etats)
    if nom not in etats:
        sys.exit(f"Sauvegarde inconnue. Disponibles : {', '.join(etats)}")
    manifeste = json.loads(etats[nom].read_text())
    for base, attendue in manifeste["bases"].items():
        if empreinte(etats[nom].parent / f"{base}.dump") != attendue:
            sys.exit(f"La sauvegarde de la base {base} est abîmée.")
    exiger_memes_cles(support / "scelles")

    # Une restauration ne remplace jamais un registre qui contient déjà quelque chose.
    docker("compose", "up", "-d", "--wait", "base-registre", "base-comptes", "base-noyau")
    if sql("base-registre", "postgres", "registre", "SELECT count(*) FROM registre.entree_journal")\
            != "0":  # fmt: skip
        sys.exit("Le registre installé ici n'est pas vide : restauration refusée.")
    coffre = Path(e["FORENSICX_COFFRE"]) / "originaux"
    coffre.mkdir(mode=0o700, exist_ok=True)
    if {p.name for p in coffre.glob("*.fxc")} - manifeste["originaux"].keys():
        sys.exit("Le coffre installé ici contient d'autres originaux : restauration refusée.")

    for fichier, attendue in manifeste["originaux"].items():
        cible = coffre / fichier
        obtenue = empreinte(cible) if cible.exists() else copier(
            support / "originaux" / fichier, cible)  # fmt: skip
        if obtenue != attendue:
            sys.exit(f"{fichier} est abîmé dans la sauvegarde.")
    scelles = Path(e["FORENSICX_SCELLES"])
    for source in (support / "scelles").glob("scelle-*.json"):
        if not (scelles / source.name).exists():
            copier(source, scelles / source.name)

    copier_resultats(support / "analyses", Path(e["FORENSICX_ANALYSES"]))

    docker("compose", "stop", *ECRIVAINS)
    # Une sauvegarde de la phase 1 n'a pas de base du noyau : elle reste vide.
    for base in manifeste["bases"]:
        service, compte = BASES[base]
        sql(service, compte, "template1", f'DROP DATABASE "{base}" WITH (FORCE)')
        sql(service, compte, "template1", f'CREATE DATABASE "{base}"')
        with (etats[nom].parent / f"{base}.dump").open("rb") as f:
            subprocess.run(  # noqa: S603
                [*commande_docker(), "compose", "exec", "-T", service, "pg_restore",
                 "-U", compte, "-d", base, "--exit-on-error", "--single-transaction"],
                cwd=ICI, stdin=f, check=True)  # fmt: skip
    if attendu := manifeste.get("inventaire"):
        ecarts = comparer(attendu, inventorier(manifeste["bases"], Path(e["FORENSICX_ANALYSES"])))
        if ecarts:
            print(*ecarts[:50], sep="\n", file=sys.stderr)
            sys.exit(f"Migration incomplète, écarts : {len(ecarts)}. Gardez l'ancien serveur.")
        print(
            f"Rien n'a été perdu : {len(attendu['tables'])} tables et"
            f" {len(attendu['resultats'])} résultats d'analyse identiques à l'ancien serveur."
        )
    docker("compose", "up", "-d", "--build", "--wait")
    print(f"Sauvegarde {nom} restaurée. Relecture de tous les originaux :", flush=True)
    return controler("--complet")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    s = p.add_subparsers(required=True)
    c = s.add_parser("creer", help="ajouter un état ; les originaux déjà copiés sont gardés")
    c.add_argument("support", type=Path)
    c.add_argument("--complet", action="store_true", help="relire aussi les originaux déjà copiés")
    c.add_argument(
        "--migration", action="store_true",
        help="pour changer de serveur : arrête celui-ci et prouve que rien ne manque",
    )  # fmt: skip
    c.set_defaults(action=creer)
    c = s.add_parser("restaurer", help="remplir une installation neuve")
    c.add_argument("support", type=Path)
    c.add_argument("--etat", help="la plus récente par défaut")
    c.set_defaults(action=restaurer)
    a = p.parse_args()
    try:
        return a.action(a)
    except subprocess.CalledProcessError as e:
        sys.exit(f"Échec : {' '.join(e.cmd[:6])}")


if __name__ == "__main__":
    sys.exit(main())
