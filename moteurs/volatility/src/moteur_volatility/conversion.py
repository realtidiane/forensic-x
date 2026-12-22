"""Convertit les sorties JSON de Volatility en constats, sans rien interpréter."""

from collections.abc import Iterator

Lignes = list[dict]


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

    Windows réutilise les PID : l'adresse et la date de création distinguent deux processus.
    """
    lignes_de_commande = {c["PID"]: (i, c["Args"]) for i, c in enumerate(commandes)}
    reunis: dict[tuple, dict] = {}
    for commande, lignes in (("windows.pslist", actifs), ("windows.psscan", trouves)):
        for i, p in enumerate(lignes):
            cle = (p["PID"], p["Offset(V)"], p["CreateTime"])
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
            constat["sources"].append(_source(commande, i))
            if commande == "windows.pslist":
                constat["donnees"]["dans_la_liste_active"] = True
                # windows.cmdline parcourt la même liste active : le PID y suffit.
                if p["PID"] in lignes_de_commande:
                    ligne, texte = lignes_de_commande[p["PID"]]
                    constat["donnees"]["ligne_de_commande"] = texte
                    constat["sources"].append(_source("windows.cmdline", ligne))
    yield from reunis.values()


def connexions(lignes: Lignes) -> Iterator[dict]:
    for i, c in enumerate(lignes):
        yield {
            "type": "connexion", "date": c["Created"], "type_date": "creation",
            "sources": [_source("windows.netscan", i)],
            "donnees": {
                "protocole": c["Proto"], "adresse_locale": c["LocalAddr"],
                "port_local": c["LocalPort"], "adresse_distante": c["ForeignAddr"],
                "port_distant": c["ForeignPort"], "etat": c["State"], "pid": c["PID"],
                "processus": c["Owner"],
            },
        }  # fmt: skip


def convertir(bruts: dict[str, Lignes]) -> Iterator[dict]:
    """Une commande qui a échoué est absente de `bruts`."""
    yield from systeme(bruts.get("windows.info", []))
    yield from processus(
        bruts.get("windows.pslist", []), bruts.get("windows.psscan", []),
        bruts.get("windows.cmdline", []),
    )  # fmt: skip
    yield from connexions(bruts.get("windows.netscan", []))
