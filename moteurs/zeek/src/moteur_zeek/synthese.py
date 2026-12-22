"""Réunit ce que les journaux de Zeek disent de chaque machine et de chaque adresse d'Internet.

Rien n'est deviné : chaque valeur est lue dans un journal, et `sources` donne ses lignes.
"""

import ipaddress
import json
import struct
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

SOURCES_MAX = 50
LISTE_MAX = 20
ADRESSES_MAX = 100_000
RENDUES_MAX = 10_000
# Ports où chaque protocole est attendu : ailleurs, il est signalé.
USUELS = {
    "http": ({80, 8000, 8008, 8080, 8888, 3128}, "HTTP"),
    "ssl": ({443, 465, 563, 636, 853, 989, 990, 993, 995, 3269, 3389, 5061, 5223, 5228, 5229, 5230,
             8443}, "session chiffrée"),
    "ssh": ({22}, "SSH"), "rdp": ({3389}, "Bureau à distance"), "dns": ({53, 5353}, "DNS"),
    "ftp": ({21}, "FTP"), "smtp": ({25, 465, 587}, "SMTP"),
}  # fmt: skip


def _lignes(bruts: Path, journal: str) -> Iterator[tuple[int, dict]]:
    chemin = bruts / f"{journal}.log"
    if chemin.exists():
        with chemin.open(encoding="utf-8", errors="replace") as f:
            for numero, ligne in enumerate(f):
                yield numero, json.loads(ligne)


@lru_cache(maxsize=65_536)
def est_externe(adresse: str) -> bool:
    try:
        ip = ipaddress.ip_address(adresse)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


def _est_adresse(nom: str) -> bool:
    try:
        ipaddress.ip_address(nom.strip("[]"))
    except ValueError:
        return False
    return True


@dataclass
class _Fiche:
    valeurs: dict[str, dict[str, None]] = field(default_factory=lambda: defaultdict(dict))
    sources: dict[tuple[str, int], None] = field(default_factory=dict)

    def noter(self, champ: str, valeur: object, journal: str, numero: int) -> None:
        if valeur and len(self.valeurs[champ]) < 1000:
            self.valeurs[champ][str(valeur)] = None
            self.sourcer(journal, numero)

    def sourcer(self, journal: str, numero: int) -> None:
        if len(self.sources) < SOURCES_MAX:
            self.sources[journal, numero] = None

    def lister(self, champ: str) -> str | None:
        valeurs = list(self.valeurs[champ])
        reste = f" et {len(valeurs) - LISTE_MAX} autres" if len(valeurs) > LISTE_MAX else ""
        return ", ".join(valeurs[:LISTE_MAX]) + reste or None

    def constat(self, genre: str, donnees: dict) -> dict:
        return {
            "type": genre, "date": None, "type_date": None, "donnees": donnees,
            "sources": [{"fichier": f"bruts/{j}.log", "ligne": n} for j, n in self.sources],
        }  # fmt: skip


def lire_compte(reponse: str) -> tuple[str, str] | None:
    """Compte et nom complet d'une réponse SAMR de niveau 21, en NDR 64 ou 32 bits."""
    try:
        contenu = bytes.fromhex(reponse)
    except ValueError:
        return None
    for mot, format_nombre in ((8, "Q"), (4, "I")):
        # Un pointeur, le niveau, six dates, puis les longueurs de chaque texte.
        entete = 2 * mot + 48
        if len(contenu) < entete + 4 * mot or struct.unpack_from("<H", contenu, mot)[0] != 21:
            continue
        longueurs = [struct.unpack_from("<HH", contenu, entete + 2 * mot * i) for i in (0, 1)]
        textes, position = [], entete + 4 * mot
        for longueur, maximum in longueurs:
            repere = struct.pack("<3" + format_nombre, maximum // 2, 0, longueur // 2)
            debut = contenu.find(repere, position)
            if not longueur or longueur % 2 or debut < 0:
                break
            debut += len(repere)
            position = debut + longueur
            textes.append(contenu[debut:position].decode("utf-16-le", "replace"))
        if len(textes) == 2 and all(t.isprintable() for t in textes):
            return textes[0], textes[1]
    return None


def machines(bruts: Path) -> list[dict]:
    fiches: dict[str, _Fiche] = defaultdict(_Fiche)
    for numero, x in _lignes(bruts, "dhcp"):
        if adresse := x.get("assigned_addr") or x.get("client_addr"):
            nom = x.get("host_name") or str(x.get("client_fqdn") or "").split(".")[0]
            valeurs = {"mac": x.get("mac"), "nom": nom, "domaine": x.get("domain")}
            for champ, valeur in valeurs.items():
                fiches[adresse].noter(champ, valeur, "dhcp", numero)
    # Un mot de passe essayé n'est pas une session : seuls les accès accordés comptent.
    for numero, x in _lignes(bruts, "kerberos"):
        compte, _, domaine = str(x.get("client") or "").partition("/")
        if x.get("success") and compte:
            fiche = fiches[x["id.orig_h"]]
            if compte.endswith("$"):
                fiche.noter("nom", compte[:-1].upper(), "kerberos", numero)
            else:
                fiche.noter("comptes", compte, "kerberos", numero)
            fiche.noter("domaine", domaine.lower(), "kerberos", numero)
    for numero, x in _lignes(bruts, "ntlm"):
        if x.get("success"):
            fiche = fiches[x["id.orig_h"]]
            fiche.noter("nom", str(x.get("hostname") or "").upper(), "ntlm", numero)
            fiche.noter("comptes", x.get("username"), "ntlm", numero)
    for numero, x in _lignes(bruts, "comptes"):
        if lu := lire_compte(str(x.get("reponse") or "")):
            fiches[x["id.orig_h"]].noter("personnes", f"{lu[1]} ({lu[0]})", "comptes", numero)
    return [
        fiche.constat("machine", {"adresse": adresse} | {
            champ: fiche.lister(champ)
            for champ in ("nom", "mac", "domaine", "comptes", "personnes")
        })
        for adresse, fiche in sorted(fiches.items())
        if fiche.sources
    ][:RENDUES_MAX]  # fmt: skip


def _noms(bruts: Path) -> dict[str, set[str]]:
    """Noms donnés à chaque adresse par le DNS, une session chiffrée ou une page web."""
    noms: dict[str, set[str]] = defaultdict(set)

    def noter(adresse: object, nom: object) -> None:
        if adresse and nom and not _est_adresse(str(nom)) and len(noms) < ADRESSES_MAX:
            noms[str(adresse)].add(str(nom).lower())

    for _, x in _lignes(bruts, "dns"):
        for reponse in x.get("answers") or []:
            if _est_adresse(str(reponse)):
                noter(reponse, x.get("query"))
    for _, x in _lignes(bruts, "ssl"):
        noter(x.get("id.resp_h"), x.get("server_name"))
    for _, x in _lignes(bruts, "http"):
        noter(x.get("id.resp_h"), str(x.get("host") or "").rpartition("@")[2].split(":")[0])
    return noms


def adresses_externes(bruts: Path) -> list[dict]:
    """Une ligne par adresse d'Internet. Celles que rien ne nomme, ou dont un protocole n'est pas
    sur un port habituel, sont en tête."""
    fiches: dict[str, _Fiche] = {}
    totaux: dict[str, dict] = {}
    for numero, x in _lignes(bruts, "conn"):
        origine, destination = x["id.orig_h"], x["id.resp_h"]
        if est_externe(origine) == est_externe(destination):
            continue
        entrant = est_externe(origine)
        adresse, machine = (origine, destination) if entrant else (destination, origine)
        if adresse not in fiches:
            if len(fiches) >= ADRESSES_MAX:
                continue
            fiches[adresse] = _Fiche()
            totaux[adresse] = {
                "connexions": 0, "envoyes": 0, "recus": 0, "premiere": x["ts"], "derniere": x["ts"],
                "duree": 0,
            }  # fmt: skip
        fiche, total = fiches[adresse], totaux[adresse]
        total["connexions"] += 1
        aller, retour = x.get("orig_bytes") or 0, x.get("resp_bytes") or 0
        total["envoyes"] += retour if entrant else aller
        total["recus"] += aller if entrant else retour
        total["premiere"] = min(total["premiere"], x["ts"])
        total["derniere"] = max(total["derniere"], x["ts"])
        total["duree"] = max(total["duree"], x.get("duration") or 0)
        fiche.noter("sens", "entrant" if entrant else "sortant", "conn", numero)
        fiche.noter("machines", machine, "conn", numero)
        service = f" {x['service']}" if x.get("service") else ""
        fiche.noter("ports", f"{x['id.resp_p']}/{x.get('proto')}{service}", "conn", numero)
        for protocole in str(x.get("service") or "").split(","):
            ports, libelle = USUELS.get(protocole, ((), None))
            if libelle and x["id.resp_p"] not in ports:
                fiche.noter("inhabituel", f"{libelle} sur le port {x['id.resp_p']}", "conn", numero)
    noms = _noms(bruts) if fiches else {}

    def rang(a: str) -> tuple:
        ordinaire = a in noms and not fiches[a].valeurs.get("inhabituel")
        return ordinaire, -totaux[a]["envoyes"] - totaux[a]["recus"], a

    ordre = sorted(fiches, key=rang)
    constats = []
    for adresse in ordre[:RENDUES_MAX]:
        fiche, total = fiches[adresse], totaux[adresse]
        for nom in sorted(noms.get(adresse, ())):
            fiche.valeurs["noms"][nom] = None
        constats.append(fiche.constat("adresse_externe", {
            "adresse": adresse, "noms": fiche.lister("noms"),
            "inhabituel": fiche.lister("inhabituel"), "sens": fiche.lister("sens"),
            "machines": fiche.lister("machines"), "ports": fiche.lister("ports"),
            "connexions": total["connexions"], "octets_envoyes": total["envoyes"],
            "octets_recus": total["recus"], "premiere": total["premiere"],
            "derniere": total["derniere"], "duree_max_s": total["duree"],
        }))  # fmt: skip
    return constats


def resumer(bruts: Path) -> list[dict]:
    return [*machines(bruts), *adresses_externes(bruts)]
