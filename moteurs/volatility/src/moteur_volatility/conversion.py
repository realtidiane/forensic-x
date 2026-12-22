"""Convertit les sorties JSON de Volatility en constats, sans rien interpréter."""

import ipaddress
from collections.abc import Iterator

Lignes = list[dict]
SOURCES_MAX = 100


def _source(commande: str, ligne: int) -> dict:
    return {"fichier": f"bruts/{commande}.json", "ligne": ligne}


def systeme(info: Lignes) -> Iterator[dict]:
    if info:
        valeurs = {ligne["Variable"]: ligne["Value"] for ligne in info}
        yield {
            "type": "systeme", "date": valeurs.get("SystemTime"), "type_date": "capture",
            "sources": [_source("windows.info", i) for i in range(len(info))], "donnees": valeurs,
        }  # fmt: skip


def processus(actifs: Lignes, trouves: Lignes, commandes: Lignes) -> Iterator[dict]:
    """Réunit la liste active, la recherche dans toute la mémoire et les lignes de commande.

    Windows réutilise les PID : le nom et la date de création distinguent deux processus.
    L'adresse ne le fait pas : la recherche donne souvent une adresse physique, la liste une adresse
    virtuelle, et une capture peut contenir deux fois la même page.
    """
    lignes_de_commande = {c["PID"]: (i, c["Args"]) for i, c in enumerate(commandes)}
    reunis: dict[tuple, dict] = {}
    for commande, lignes in (("windows.pslist", actifs), ("windows.psscan", trouves)):
        for i, p in enumerate(lignes):
            cle = (p["PID"], p["PPID"], p["ImageFileName"], p["CreateTime"])
            if p["CreateTime"] is None:  # Reste abîmé : rien ne dit que deux sont le même.
                cle += (p["Offset(V)"],)
            constat = reunis.setdefault(
                cle,
                {
                    "type": "processus", "date": p["CreateTime"], "type_date": "creation",
                    "sources": [],
                    "donnees": {
                        "pid": p["PID"], "pid_parent": p["PPID"], "nom": p["ImageFileName"],
                        "fin": p["ExitTime"], "session": p["SessionId"], "threads": p["Threads"],
                        "wow64": p["Wow64"], "adresse": hex(p["Offset(V)"]),
                        "ligne_de_commande": None, "dans_la_liste_active": False,
                    },
                },
            )  # fmt: skip
            if len(constat["sources"]) < SOURCES_MAX - 1:
                constat["sources"].append(_source(commande, i))
            constat["donnees"]["fin"] = constat["donnees"]["fin"] or p["ExitTime"]
            if commande == "windows.pslist":
                constat["donnees"]["dans_la_liste_active"] = True
                # windows.cmdline parcourt la même liste active : le PID y suffit.
                if p["PID"] in lignes_de_commande:
                    ligne, texte = lignes_de_commande[p["PID"]]
                    constat["donnees"]["ligne_de_commande"] = texte
                    constat["sources"].append(_source("windows.cmdline", ligne))
    yield from reunis.values()


def _externe(adresse: object) -> bool:
    try:
        return ipaddress.ip_address(str(adresse)).is_global
    except ValueError:
        return False


def connexions(lignes: Lignes) -> Iterator[dict]:
    """Celles qui sortent vers Internet d'abord : un serveur DNS en ouvre des milliers d'autres."""
    reunies: dict[tuple, dict] = {}
    for i, c in enumerate(lignes):
        donnees = {
            "protocole": c["Proto"], "adresse_locale": c["LocalAddr"],
            "port_local": c["LocalPort"], "adresse_distante": c["ForeignAddr"],
            "port_distant": c["ForeignPort"], "etat": c["State"], "pid": c["PID"],
            "processus": c["Owner"],
        }  # fmt: skip
        constat = reunies.setdefault(
            (c["Created"], *donnees.values()),
            {
                "type": "connexion", "date": c["Created"], "type_date": "creation", "sources": [],
                "donnees": donnees,
            },
        )  # fmt: skip
        if len(constat["sources"]) < SOURCES_MAX:
            constat["sources"].append(_source("windows.netscan", i))
    yield from sorted(
        reunies.values(), key=lambda c: not _externe(c["donnees"]["adresse_distante"])
    )


def zones(lignes: Lignes) -> Iterator[dict]:
    """Mémoire à la fois modifiable et exécutable. Celles qui contiennent un programme d'abord."""
    constats = [
        {
            "type": "zone_executable", "date": None, "type_date": None,
            "sources": [_source("windows.malware.malfind", i)],
            "donnees": {
                "pid": z["PID"], "processus": z["Process"], "adresse": hex(z["Start VPN"]),
                "octets": z["End VPN"] - z["Start VPN"] + 1, "protection": z["Protection"],
                "programme": z["Notes"] == "MZ header", "contenu": str(z["Hexdump"]).strip(),
                "instructions": str(z["Disasm"]).strip('"\n').replace("\t", " "),
            },
        }
        for i, z in enumerate(lignes)
    ]  # fmt: skip
    yield from sorted(constats, key=lambda c: not c["donnees"]["programme"])


def convertir(bruts: dict[str, Lignes]) -> Iterator[dict]:
    """Une commande qui a échoué est absente de `bruts`."""
    yield from systeme(bruts.get("windows.info", []))
    yield from processus(
        bruts.get("windows.pslist", []), bruts.get("windows.psscan", []),
        bruts.get("windows.cmdline", []),
    )  # fmt: skip
    yield from connexions(bruts.get("windows.netscan", []))
    yield from zones(bruts.get("windows.malware.malfind", []))
