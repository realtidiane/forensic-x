"""Du texte lisible à partir de contenus hostiles, avec des limites partout."""

import re
from html.parser import HTMLParser

TEXTE_MAX = 200_000
# Le noyau coupe une valeur à 40 000 caractères.
EXTRAIT_MAX = 20_000
LIENS_MAX = 100
INVISIBLES = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffe\uffff\ud800-\udfff]")
LIEN = re.compile(r"(?:https?|ftp)://[^\s<>\"'\[\]{}|\\^`\x00-\x1f]{3,2000}", re.I)


def propre(texte: str | None, limite: int = 2000) -> str | None:
    if texte is None:
        return None
    return INVISIBLES.sub("", str(texte)[: limite * 2]).strip()[:limite] or None


def decoder(octets: bytes, jeu: str | None = None, utf8_d_abord: bool = False) -> str:
    if octets.startswith((b"\xff\xfe", b"\xfe\xff")):
        return octets.decode("utf-16", errors="replace")
    for essai in ("utf-8" if utf8_d_abord else None, jeu, "utf-8", "cp1252"):
        try:
            if essai:
                return octets.decode(essai)
        except (LookupError, UnicodeDecodeError, ValueError):
            continue
    return octets.decode("latin-1")


def paragraphes(texte: str) -> str:
    """Au plus une ligne vide de suite, pour qu'un message se lise."""
    texte = INVISIBLES.sub("", texte.replace("\r\n", "\n").replace("\r", "\n"))
    texte = re.sub(r"[ \t\xa0]+\n", "\n", texte)
    return re.sub(r"\n{3,}", "\n\n", texte).strip()


class _Html(HTMLParser):
    BLOCS = frozenset(("p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "table", "blockquote"))
    MUETS = frozenset(("script", "style", "title"))

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.morceaux: list[str] = []
        self.liens: list[str] = []
        self.muet = 0
        self.longueur = 0

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag in self.MUETS:
            self.muet += 1
        elif tag in self.BLOCS:
            self.morceaux.append("\n")
        for nom, valeur in attrs:
            if nom in ("href", "src") and valeur and LIEN.match(valeur):
                self.liens.append(valeur[:2000])

    def handle_endtag(self, tag: str) -> None:
        if tag in self.MUETS:
            self.muet = max(0, self.muet - 1)

    def handle_data(self, data: str) -> None:
        if not self.muet and self.longueur < TEXTE_MAX:
            self.longueur += len(data)
            self.morceaux.append(re.sub(r"\s+", " ", data))


def html(contenu: str) -> tuple[str, list[str]]:
    lecteur = _Html()
    lecteur.feed(contenu[: TEXTE_MAX * 20])
    return paragraphes("".join(lecteur.morceaux))[:TEXTE_MAX], lecteur.liens


def liens(texte: str, autres: list[str] = ()) -> list[str]:
    """Les adresses web citées, sans doublon, dans l'ordre."""
    trouves = [x.rstrip(".,;:!?)") for x in LIEN.findall(texte)]
    return list(dict.fromkeys([*trouves, *autres]))[:LIENS_MAX]


RTF_MUETS = frozenset(
    "fonttbl colortbl stylesheet info pict object themedata colorschememapping datastore"
    " latentstyles listtable listoverridetable generator rsidtbl xmlnstbl mmathPr header footer"
    " htmltag".split()
)
JETON = re.compile(
    r"\\([a-z]{1,32})(-?\d{1,10})? ?|\\'([0-9a-f]{2})|\\([^a-z])|([{}])|[\r\n]+|(.)", re.I
)


def rtf(contenu: bytes) -> str:
    """Le texte d'un RTF, sans ses tables ni ses objets."""
    page = re.search(rb"\\ansicpg(\d{3,5})", contenu[:2000])
    jeu = f"cp{page.group(1).decode()}" if page else "cp1252"
    pile: list[tuple[bool, int]] = []
    muet, saut, passer, longueur = False, 1, 0, 0
    sortie: list[str] = []
    for m in JETON.finditer(contenu[: TEXTE_MAX * 20].decode("latin-1")):
        mot, nombre, hexa, signe, accolade, lettre = m.groups()
        if accolade == "{":
            pile.append((muet, saut))
        elif accolade == "}":
            muet, saut = pile.pop() if pile else (False, 1)
        elif signe == "*":
            muet = True
        elif mot:
            if mot in RTF_MUETS:
                muet = True
            elif mot in ("par", "line", "row") and not muet:
                sortie.append("\n")
            elif mot in ("tab", "cell") and not muet:
                sortie.append("\t")
            elif mot == "htmlrtf":
                # Entre \\htmlrtf et \\htmlrtf0, Outlook répète pour RTF ce que la page dit déjà.
                muet = nombre != "0"
            elif mot == "uc":
                saut = int(nombre or 1)
            elif mot == "u" and nombre and not muet:
                sortie.append(chr(int(nombre) % 65536))
                passer = saut
        elif muet:
            continue
        elif passer and (hexa or lettre):
            passer -= 1
        elif hexa:
            sortie.append(decoder(bytes.fromhex(hexa), jeu))
        elif lettre or signe in ("\\", "{", "}"):
            sortie.append(lettre or signe)
        longueur += 1
        if len(sortie) > TEXTE_MAX:
            break
    # Une paire UTF-16 est écrite en deux nombres.
    texte = "".join(sortie).encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    return paragraphes(texte)
