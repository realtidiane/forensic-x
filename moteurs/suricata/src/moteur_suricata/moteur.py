"""Moteur réseau : lance Suricata sur une capture et rend ses alertes au format commun."""

import json
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path

from .captures import Capture, examiner, preparer
from .echange import Bilan, Echec, empreinte, lancer, servir

SORTIE = "alertes.jsonl"
# Priorité donnée par la règle, de 1 (la plus haute) à 4.
GRAVITES = {1: "high", 2: "medium", 3: "low", 4: "low"}
CONSTATS_MAX = 20_000
DETAILS_MAX = 2_000
REGLES = re.compile(r"(\d+) rules successfully loaded, (\d+) rules failed")
# Protocoles dont Suricata joint les champs à l'alerte.
PROTOCOLES = ("http", "dns", "tls", "smb", "ssh", "smtp", "email", "ftp", "rdp", "krb5", "fileinfo")


def _date(valeur: str | None) -> str | None:
    if not valeur:
        return None
    return datetime.fromisoformat(valeur).astimezone(UTC).isoformat().replace("+00:00", "Z")


def _details(alerte: dict) -> str:
    lignes = [
        f"{protocole}.{nom} : {valeur}"
        for protocole in PROTOCOLES
        if isinstance(alerte.get(protocole), dict)
        for nom, valeur in alerte[protocole].items()
        if valeur not in ("", None)
    ]
    details = "\n".join(lignes)
    if len(details) > DETAILS_MAX:
        details = details[:DETAILS_MAX] + "\n(suite dans la sortie brute)"
    return details


def convertir(numero: int, a: dict) -> dict:
    regle = a["alert"]
    precisions = regle.get("metadata", {})
    # L'origine est la machine qui a ouvert la connexion, comme dans les constats de Zeek.
    flux = a.get("flow", {}) if "src_ip" in a.get("flow", {}) else a
    return {
        "type": "alerte", "date": _date(a.get("timestamp")), "type_date": "capture",
        "sources": [{"fichier": f"bruts/{SORTIE}", "ligne": numero}],
        "donnees": {
            "gravite": GRAVITES.get(regle.get("severity"), "high"),
            "regle": regle.get("signature"),
            "id_regle": f"{regle.get('gid')}:{regle.get('signature_id')}:{regle.get('rev')}",
            "auteurs_de_la_regle": "Emerging Threats Open",
            "techniques": ", ".join(precisions.get("mitre_technique_id", [])),
            "categorie": regle.get("category"),
            "origine": flux.get("src_ip"), "port_origine": flux.get("src_port"),
            "destination": flux.get("dest_ip"), "port_destination": flux.get("dest_port"),
            "protocole": a.get("app_proto") or a.get("proto"),
            "paquet": a.get("pcap_cnt"),
            "details": _details(a),
        },
    }  # fmt: skip


def lire_alertes(sortie: Path) -> tuple[Iterator[dict], int]:
    """Les alertes à montrer, des plus graves aux moins graves, et leur nombre total."""
    par_gravite: dict[str, list[tuple[str, int, dict]]] = {}
    nombres: Counter = Counter()
    with sortie.open(encoding="utf-8", errors="replace") as f:
        for numero, ligne in enumerate(f):
            alerte = json.loads(ligne)
            gravite = GRAVITES.get(alerte["alert"].get("severity"), "high")
            nombres[gravite] += 1
            gardees = par_gravite.setdefault(gravite, [])
            if len(gardees) < CONSTATS_MAX:
                gardees.append((alerte.get("timestamp", ""), numero, alerte))
    triees = [
        (numero, alerte)
        for gravite in ("high", "medium", "low")
        for _, numero, alerte in sorted(par_gravite.get(gravite, []), key=lambda a: a[:2])
    ]
    return (convertir(*a) for a in triees[:CONSTATS_MAX]), nombres.total()


@dataclass(frozen=True)
class Suricata:
    programme: Path = Path("/usr/bin/suricata")
    configuration: Path = Path("/opt/suricata.yaml")
    regles: Path = Path("/opt/regles")

    def analyser(self, copie: Path, bruts: Path) -> Bilan:
        capture = examiner(copie)
        if not capture.paquets:
            # Sans premier paquet, Suricata attend une minute puis s'arrête en erreur.
            raise Echec("Cette capture ne contient aucun paquet lisible.")
        lisible = preparer(copie, capture, bruts.parent / "travail")
        toutes = self.regles / "toutes.rules"
        # Deux machines d'un même réseau peuvent s'attaquer : toute adresse compte comme extérieure.
        # Une capture commence souvent au milieu d'une connexion : midstream les suit aussi.
        execution = lancer(
            "suricata", self.programme,
            ["-c", str(self.configuration), "-S", str(toutes), "-r", str(lisible), "-l", ".",
             "-k", "none", "--runmode", "single", "--set", "vars.address-groups.EXTERNAL_NET=any",
             "--set", "stream.midstream=true"],
            bruts,
        )  # fmt: skip
        sortie = bruts / SORTIE
        if execution["code"] != 0 or not sortie.is_file():
            raise Echec("Suricata s'est arrêté en erreur. Le détail est dans les sorties brutes.")
        journal = (bruts / "suricata.log").read_text(encoding="utf-8", errors="replace")
        bilan_regles = REGLES.search(journal)
        chargees, refusees = map(int, bilan_regles.groups()) if bilan_regles else (0, 0)
        if not chargees:
            raise Echec("Suricata n'a chargé aucune règle : l'absence d'alerte ne prouverait rien.")
        constats, total = lire_alertes(sortie)
        date = (self.regles / "DATE").read_text().strip()
        return Bilan(
            "terminee" if capture.entiere else "partielle",
            _message(capture, total, chargees, date),
            constats,
            {
                "outil": "Suricata", "version": (self.regles / "VERSION").read_text().strip(),
                "moteur": version("moteur-suricata"), "commandes": [execution],
                "paquets": capture.paquets, "octets_lus": capture.utile,
                "octets_de_la_capture": capture.taille,
                "regles": {
                    "jeu": "Emerging Threats Open", "date": date, "sha256": empreinte(toutes),
                    "chargees": chargees, "refusees": refusees,
                },
            },
        )  # fmt: skip


def _message(capture: Capture, total: int, chargees: int, date: str) -> str:
    phrases = [f"Paquets lus : {capture.paquets}."]
    if not capture.entiere:
        phrases.append(
            f"La capture est coupée ou abîmée : seuls {capture.utile} octets sur"
            f" {capture.taille} ont été lus."
        )
    if not total:
        phrases.append("Aucune alerte, ce qui ne prouve pas l'absence d'attaque.")
    if total > CONSTATS_MAX:
        phrases.append(f"Seules les {CONSTATS_MAX} alertes les plus graves sur {total} sont ici.")
    phrases.append(f"{chargees} règles Emerging Threats Open du {date}.")
    return " ".join(phrases)


def principal() -> None:
    servir(Suricata().analyser)
