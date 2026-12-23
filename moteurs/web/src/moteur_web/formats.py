"""Lit une ligne de journal d'Apache, de nginx ou d'IIS. Rien n'est deviné : ce qui manque est vide.

Le contenu vient de machines attaquées : une ligne peut être fausse, coupée ou piégée."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import ip_address

TEXTE_MAX = 4_000
CITE = r'"((?:[^"\\]|\\.)*+)"'
# Format « common » ou « combined », avec ou sans le nom du site en tête.
APACHE = re.compile(
    r"(\S{1,300}) (\S{1,300}) (\S.{0,300}?) \[([^\]]{20,40})\] "
    + CITE + r" (\d{3}) (\d+|-)(?: " + CITE + " " + CITE + r")?(?: .*)?"
)  # fmt: skip
REQUETE = re.compile(r"([A-Za-z_]{1,30}) (.*?)(?: HTTP/[\d.]{1,5})?", re.DOTALL)
MOIS = {
    m: n for n, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1)
}
DATE = re.compile(r"(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}:\d{2}:\d{2}) ([+-]\d{4})")


@dataclass(frozen=True)
class Requete:
    date: datetime
    client: str
    compte: str | None
    methode: str | None
    adresse: str
    statut: int
    octets: int | None
    page_precedente: str | None
    logiciel: str | None
    site: str | None


Lecteur = Callable[[str], Requete | None]


def _vide(valeur: str | None) -> str | None:
    return None if valeur in (None, "", "-") else valeur[:TEXTE_MAX]


def _est_adresse(texte: str) -> bool:
    try:
        return bool(ip_address(texte))
    except ValueError:
        return False


def _visiteur(premier: str, second: str, reste: str) -> tuple[str | None, str, str]:
    """Le site, le visiteur et son compte. Le compte est choisi par le visiteur et peut contenir des
    espaces : il ne doit pas pouvoir faire lire une autre adresse que la sienne."""
    if " " in reste and _est_adresse(second) and not _est_adresse(premier):
        return premier, second, reste.partition(" ")[2]
    return None, premier, reste


def lire_apache(ligne: str) -> Requete | None:
    m = APACHE.fullmatch(ligne)
    if not m or not (d := DATE.fullmatch(m[4])) or d[2] not in MOIS:
        return None
    try:
        date = datetime.strptime(
            f"{d[1]}/{MOIS[d[2]]}/{d[3]} {d[4]} {d[5]}", "%d/%m/%Y %H:%M:%S %z"
        )
        date = date.astimezone(UTC)
    except (ValueError, OverflowError):
        return None
    demande = REQUETE.fullmatch(m[5])
    site, client, compte = _visiteur(m[1], m[2], m[3])
    return Requete(
        date, client, _vide(compte), demande[1] if demande else None,
        (demande[2] if demande else m[5])[:TEXTE_MAX], int(m[6]),
        int(m[7]) if m[7] != "-" else None, _vide(m[8]), _vide(m[9]), site,
    )  # fmt: skip


class Iis:
    """Le format « W3C » : une ligne « #Fields » donne le nom des colonnes, et peut changer."""

    def __init__(self) -> None:
        self.champs: list[str] = []

    def __call__(self, ligne: str) -> Requete | None:
        if ligne.startswith("#"):
            if ligne.startswith("#Fields: "):
                self.champs = ligne.removeprefix("#Fields: ").split()
            return None
        valeurs = ligne.split(" ")
        if not self.champs or len(valeurs) != len(self.champs):
            return None
        v = dict(zip(self.champs, valeurs, strict=True))
        try:
            # IIS écrit en UTC, sauf si l'administrateur a changé ce réglage.
            date = datetime.fromisoformat(f"{v['date']}T{v['time']}+00:00")
            client, statut, chemin = v["c-ip"], int(v["sc-status"]), v["cs-uri-stem"]
        except (KeyError, ValueError):
            return None
        question = _vide(v.get("cs-uri-query"))
        octets = v.get("sc-bytes", "")
        logiciel = _vide(v.get("cs(User-Agent)"))
        return Requete(
            date, client, _vide(v.get("cs-username")), _vide(v.get("cs-method")),
            (f"{chemin}?{question}" if question else chemin)[:TEXTE_MAX], statut,
            int(octets) if octets.isdecimal() else None, _vide(v.get("cs(Referer)")),
            logiciel.replace("+", " ") if logiciel else None, _vide(v.get("cs-host")),
        )  # fmt: skip


def reconnaitre(debut: list[str]) -> Lecteur | None:
    """Le lecteur du format, d'après les premières lignes, ou rien."""
    if any(ligne.startswith("#Fields: ") and "cs-uri-stem" in ligne for ligne in debut):
        return Iis()
    lues = [ligne for ligne in debut if ligne.strip()]
    reconnues = sum(lire_apache(ligne) is not None for ligne in lues)
    return lire_apache if reconnues and reconnues * 2 >= len(lues) else None
