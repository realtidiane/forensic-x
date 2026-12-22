"""Moteur réseau : lance Zeek sur une capture et rend ses journaux au format commun."""

import json
from collections.abc import Iterator
from dataclasses import dataclass
from importlib.metadata import version
from itertools import chain, islice
from pathlib import Path

from .captures import Capture, examiner, preparer
from .echange import Bilan, Echec, lancer, servir
from .synthese import resumer

CONSTATS_MAX = 1_000_000
VALEUR_MAX = 2_000
# Journaux sur le fonctionnement de Zeek, sans rapport avec la capture, et réponses codées dont
# `synthese.py` tire les noms.
INTERNES = {
    "packet_filter", "reporter", "loaded_scripts", "stats", "capture_loss", "analyzer", "comptes",
}  # fmt: skip
EXTREMITES = {
    "origine": "id.orig_h", "port_origine": "id.orig_p",
    "destination": "id.resp_h", "port_destination": "id.resp_p", "connexion": "uid",
}  # fmt: skip
# Journal de Zeek : type du constat, puis chaque valeur rendue et son nom chez Zeek.
JOURNAUX = {
    "http": ("echange_web", {
        "methode": "method", "hote": "host", "adresse": "uri", "statut": "status_code",
        "logiciel": "user_agent", "provenance": "referrer", "utilisateur": "username",
        "octets_envoyes": "request_body_len", "octets_recus": "response_body_len",
        "contenu_recu": "resp_mime_types", "fichiers_envoyes": "orig_fuids",
        "fichiers_recus": "resp_fuids",
    }),
    "dns": ("nom_demande", {
        "nom": "query", "genre": "qtype_name", "code": "rcode_name", "reponses": "answers",
        "protocole": "proto",
    }),
    "ssl": ("session_tls", {
        "serveur": "server_name", "version": "version", "chiffrement": "cipher",
        "etablie": "established", "certificats": "cert_chain_fps",
    }),
    "x509": ("certificat", {
        "empreinte": "fingerprint", "sujet": "certificate.subject",
        "emetteur": "certificate.issuer", "numero_de_serie": "certificate.serial",
        "valable_du": "certificate.not_valid_before", "valable_au": "certificate.not_valid_after",
        "noms": "san.dns",
    }),
    "files": ("fichier", {
        "fichier": "fuid", "nom": "filename", "genre": "mime_type", "protocole": "source",
        "envoye_par_origine": "is_orig", "octets": "seen_bytes",
        "octets_manquants": "missing_bytes", "md5": "md5", "sha1": "sha1", "sha256": "sha256",
    }),
    "conn": ("flux", {
        "protocole": "proto", "service": "service", "duree_s": "duration",
        "octets_envoyes": "orig_bytes", "octets_recus": "resp_bytes", "etat": "conn_state",
        "octets_manquants": "missed_bytes",
    }),
}  # fmt: skip

NOMS = {
    "conn": "connexions réseau", "dns": "noms demandés", "files": "fichiers",
    "http": "pages web", "ssl": "sessions chiffrées", "x509": "certificats",
}  # fmt: skip


def _borner(valeur: object) -> object:
    if isinstance(valeur, list):
        valeur = ", ".join(map(str, valeur))
    if isinstance(valeur, str) and len(valeur) > VALEUR_MAX:
        return valeur[:VALEUR_MAX] + " (suite dans la sortie brute)"
    return valeur


def convertir(journal: str, numero: int, ligne: dict) -> dict:
    if journal in JOURNAUX:
        genre, champs = JOURNAUX[journal]
        if journal != "x509":
            champs = EXTREMITES | champs
        donnees = {nom: _borner(ligne.get(source)) for nom, source in champs.items()}
    else:
        # Les autres protocoles n'ont pas de forme commune : leurs valeurs restent en texte.
        genre = "echange"
        connus = {"ts", *EXTREMITES.values()}
        details = "\n".join(
            f"{nom} : {_borner(valeur)}" for nom, valeur in ligne.items() if nom not in connus
        )
        donnees = {nom: ligne.get(source) for nom, source in EXTREMITES.items()}
        donnees |= {"journal": journal, "details": _borner(details)}
    return {
        "type": genre, "date": ligne.get("ts"), "type_date": "capture",
        "sources": [{"fichier": f"bruts/{journal}.log", "ligne": numero}], "donnees": donnees,
    }  # fmt: skip


def compter(bruts: Path) -> dict[str, int]:
    """Nombre de lignes par journal."""
    nombres = {}
    for chemin in bruts.glob("*.log"):
        if chemin.stem not in INTERNES:
            with chemin.open("rb") as f:
                nombres[chemin.stem] = sum(1 for _ in f)
    # Si le maximum est atteint, seuls les journaux les plus longs sont coupés : un nom demandé
    # deux millions de fois ne doit pas cacher les trois pages web de la capture.
    return dict(sorted(nombres.items(), key=lambda n: (n[1], n[0])))


def lire(bruts: Path, nombres: dict[str, int]) -> Iterator[dict]:
    for journal in nombres:
        with (bruts / f"{journal}.log").open(encoding="utf-8", errors="replace") as f:
            for numero, ligne in enumerate(f):
                yield convertir(journal, numero, json.loads(ligne))


@dataclass(frozen=True)
class Zeek:
    dossier: Path = Path("/usr/local/zeek")

    def analyser(self, copie: Path, bruts: Path) -> Bilan:
        capture = examiner(copie)
        lisible = preparer(copie, capture, bruts.parent / "travail")
        # -D : mêmes identifiants à chaque analyse. -C : la carte réseau calcule souvent les sommes
        # de contrôle après la capture ; sans cela, Zeek écarterait ces paquets.
        execution = lancer(
            "zeek", self.dossier / "bin" / "zeek",
            ["-D", "-C", "-r", str(lisible), "frameworks/files/hash-all-files",
             str(Path(__file__).with_name("comptes.zeek")),
             "LogAscii::use_json=T", "LogAscii::json_timestamps=JSON::TS_ISO8601"],
            bruts,
        )  # fmt: skip
        nombres = compter(bruts)
        if execution["code"] != 0 and not nombres:
            raise Echec("Zeek s'est arrêté en erreur. Le détail est dans les sorties brutes.")
        resume = resumer(bruts)
        complet = capture.entiere and execution["code"] == 0
        return Bilan(
            "terminee" if complet else "partielle",
            _message(capture, nombres, execution["code"] == 0, len(resume)),
            islice(chain(resume, lire(bruts, nombres)), CONSTATS_MAX),
            {
                "outil": "Zeek", "version": (self.dossier / "VERSION").read_text().strip(),
                "moteur": version("moteur-zeek"), "commandes": [execution],
                "paquets": capture.paquets, "octets_lus": capture.utile,
                "octets_de_la_capture": capture.taille, "lignes_par_journal": nombres,
            },
        )  # fmt: skip


def _message(capture: Capture, nombres: dict[str, int], reussi: bool, resume: int) -> str:
    phrases = [f"Paquets lus : {capture.paquets}. Connexions : {nombres.get('conn', 0)}."]
    if not capture.entiere:
        phrases.append(
            f"La capture est coupée ou abîmée : seuls {capture.utile} octets sur"
            f" {capture.taille} ont été lus."
        )
    if not reussi:
        phrases.append("Zeek s'est arrêté avant la fin : des connexions peuvent manquer.")
    reste, coupes = max(0, CONSTATS_MAX - resume), []
    for nom, nombre in nombres.items():
        if nombre > reste:
            coupes.append(f"{NOMS.get(nom, nom)}, {reste} sur {nombre}")
        reste = max(0, reste - nombre)
    if coupes:
        phrases.append(
            f"Trop de constats pour tout montrer : {' ; '.join(coupes)}. Le reste est dans les"
            " sorties brutes."
        )
    return " ".join(phrases)


def principal() -> None:
    servir(Zeek().analyser)
