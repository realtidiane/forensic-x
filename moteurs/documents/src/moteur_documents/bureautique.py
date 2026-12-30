"""Documents, PDF et images : leurs informations cachées et leur texte."""

import io
import itertools
import json
import plistlib
import re
import struct
import warnings
import zipfile
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from xml.etree import ElementTree  # noqa: S405

from .lu import Illisible, iso
from .texte import TEXTE_MAX, decoder, html, paragraphes, propre, rtf
from .windows import pense_betes, pense_betes_10

XML_MAX = 64 * 1024**2
PAGES_MAX = 300
PARTIES_WORD = r"word/(document\d*|header\d*|footer\d*|footnotes|endnotes|comments)\.xml"


def _xml(z: zipfile.ZipFile, nom: str) -> Iterator[tuple[str, ElementTree.Element]]:
    """Les éléments d'un membre, dans l'ordre de leur fin. Un document honnête n'a pas de DTD."""
    try:
        fiche = z.getinfo(nom)
        if fiche.file_size > XML_MAX:
            return
        contenu = z.read(nom)
    except (KeyError, RuntimeError, OSError, zipfile.BadZipFile):
        return
    if b"<!DOCTYPE" in contenu[:4096] or b"<!ENTITY" in contenu:
        raise Illisible("document avec des entités XML, laissé de côté")
    try:
        for _, element in ElementTree.iterparse(io.BytesIO(contenu)):  # noqa: S314
            yield element.tag.rpartition("}")[2], element
    except ElementTree.ParseError:
        return


def _date(texte: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat((texte or "").strip()) if texte else None
    except ValueError:
        return None


def _ooxml_infos(z: zipfile.ZipFile) -> dict:
    lu = {}
    for membre in ("docProps/core.xml", "docProps/app.xml"):
        lu |= {nom: e.text for nom, e in _xml(z, membre) if e.text and e.text.strip()}
    externes = []
    for x in z.namelist():
        if x.endswith(".rels") and len(externes) < 100:
            externes += [e.get("Target", "") for _, e in _xml(z, x)
                         if e.get("TargetMode") == "External"]  # fmt: skip
    return {
        "auteur": lu.get("creator"), "modifie_par": lu.get("lastModifiedBy"),
        "titre": lu.get("title") or lu.get("subject"), "societe": lu.get("Company"),
        "logiciel": " ".join(x for x in (lu.get("Application"), lu.get("AppVersion")) if x) or None,
        "cree_le": _date(lu.get("created")), "modifie_le": _date(lu.get("modified")),
        "imprime_le": _date(lu.get("lastPrinted")), "revisions": lu.get("revision"),
        "pages": lu.get("Pages") or lu.get("Slides"), "liens": list(dict.fromkeys(externes)),
        "macros": any(x.lower().endswith("vbaproject.bin") for x in z.namelist()) or None,
    }  # fmt: skip


def _naturel(nom: str) -> list:
    return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", nom)]


def _assembler(morceaux: Iterator[str]) -> str:
    sortie, longueur = [], 0
    for x in morceaux:
        sortie.append(x)
        longueur += len(x)
        if longueur > TEXTE_MAX:
            break
    return "".join(sortie)[:TEXTE_MAX]


def _paragraphes_xml(z: zipfile.ZipFile, membres: list[str]) -> Iterator[str]:
    for membre in membres:
        for nom, e in _xml(z, membre):
            if nom == "t" and e.text:
                yield e.text
            elif nom in ("p", "br"):
                yield "\n"
            elif nom == "tab":
                yield "\t"
        yield "\n"


def docx(chemin: Path) -> dict:
    with zipfile.ZipFile(chemin) as z:
        noms = sorted(
            x for x in z.namelist()
            if re.fullmatch(PARTIES_WORD, x)
        )  # fmt: skip
        noms.sort(key=lambda x: not x.startswith("word/document"))
        return _ooxml_infos(z) | {"texte": _assembler(_paragraphes_xml(z, noms))}


def pptx(chemin: Path) -> dict:
    with zipfile.ZipFile(chemin) as z:
        noms = sorted(
            (x for x in z.namelist()
             if re.fullmatch(r"ppt/(slides/slide|notesSlides/notesSlide)\d+\.xml", x)),
            key=_naturel,
        )  # fmt: skip
        noms.sort(key=lambda x: "notes" in x)
        return _ooxml_infos(z) | {"texte": _assembler(_paragraphes_xml(z, noms))}


def _cellules(z: zipfile.ZipFile) -> Iterator[str]:
    communs = ["".join(t.text or "" for t in e.iter() if t.tag.endswith("}t"))
               for nom, e in _xml(z, "xl/sharedStrings.xml") if nom == "si"]  # fmt: skip
    for feuille in sorted((x for x in z.namelist() if x.startswith("xl/worksheets/sheet")),
                          key=_naturel):  # fmt: skip
        for nom, e in _xml(z, feuille):
            if nom == "row":
                yield "\n"
            elif nom == "c":
                valeur = "".join(x.text or "" for x in e.iter()
                                 if x.tag.rpartition("}")[2] in ("v", "t"))  # fmt: skip
                if e.get("t") == "s" and valeur.isdigit() and int(valeur) < len(communs):
                    valeur = communs[int(valeur)]
                if valeur:
                    yield valeur + "\t"
        yield "\n"


def xlsx(chemin: Path) -> dict:
    with zipfile.ZipFile(chemin) as z:
        return _ooxml_infos(z) | {"texte": _assembler(_cellules(z))}


def opendocument(chemin: Path) -> dict:
    with zipfile.ZipFile(chemin) as z:
        lu = {nom: e.text for nom, e in _xml(z, "meta.xml") if e.text and e.text.strip()}

        def morceaux() -> Iterator[str]:
            for nom, e in _xml(z, "content.xml"):
                if nom in ("p", "h"):
                    yield "".join(e.itertext()) + "\n"

        return {
            "auteur": lu.get("initial-creator"), "modifie_par": lu.get("creator"),
            "titre": lu.get("title"), "logiciel": lu.get("generator"),
            "cree_le": _date(lu.get("creation-date")), "modifie_le": _date(lu.get("date")),
            "imprime_le": _date(lu.get("print-date")), "revisions": lu.get("editing-cycles"),
            "texte": _assembler(morceaux()),
        }  # fmt: skip


def xps(chemin: Path) -> dict:
    with zipfile.ZipFile(chemin) as z:
        pages = sorted((x for x in z.namelist() if x.lower().endswith(".fpage")), key=_naturel)

        def morceaux() -> Iterator[str]:
            for page in pages[:PAGES_MAX]:
                for nom, e in _xml(z, page):
                    if nom == "Glyphs" and e.get("UnicodeString"):
                        yield e.get("UnicodeString") + "\n"

        return _ooxml_infos(z) | {"pages": len(pages), "texte": _assembler(morceaux())}


# --- Documents Office 97-2003 ---


def _ole_infos(o: object) -> dict:
    try:
        m = o.get_metadata()
    except Exception:
        # olefile lève des erreurs variées sur des propriétés abîmées.
        return {}
    page = m.codepage if isinstance(m.codepage, int) else 1252
    jeu = "utf-8" if page in (65001, -535) else f"cp{page % 65536}"

    def t(v: object) -> str | None:
        return decoder(v, jeu) if isinstance(v, bytes) else str(v) if v else None

    macros = any(
        c[-1].upper() in ("VBA", "_VBA_PROJECT") for c in o.listdir(streams=True, storages=True)
    )
    return {
        "auteur": t(m.author), "modifie_par": t(m.last_saved_by), 
        "titre": t(m.title) or t(m.subject),
        "societe": t(m.company), "logiciel": t(m.creating_application), "cree_le": m.create_time,
        "modifie_le": m.last_saved_time, "imprime_le": m.last_printed,
        "revisions": t(m.revision_number), "pages": m.num_pages or m.slides or None,
        "macros": macros or None,
    }  # fmt: skip


def _texte_doc(o: object) -> str:
    """Le texte d'un .doc, par sa table des morceaux (MS-DOC, « Clx »)."""
    corps = o.openstream("WordDocument").read(XML_MAX)
    if len(corps) < 0x1AA or struct.unpack_from("<H", corps)[0] != 0xA5EC:
        return ""
    drapeaux = struct.unpack_from("<H", corps, 0x0A)[0]
    table = "1Table" if drapeaux & 0x0200 else "0Table"
    if drapeaux & 0x0100:
        raise Illisible("document protégé par un mot de passe")
    debut, taille = struct.unpack_from("<II", corps, 0x01A2)
    clx = o.openstream(table).read(XML_MAX)[debut : debut + taille]
    ou = 0
    while ou + 3 <= len(clx) and clx[ou] == 1:
        ou += 3 + struct.unpack_from("<H", clx, ou + 1)[0]
    if ou + 5 > len(clx) or clx[ou] != 2:
        return ""
    plc = clx[ou + 5 : ou + 5 + struct.unpack_from("<I", clx, ou + 1)[0]]
    n = (len(plc) - 4) // 12
    bornes = struct.unpack_from(f"<{n + 1}I", plc)
    morceaux = []
    for i in range(n):
        fc = struct.unpack_from("<I", plc, 4 * (n + 1) + 8 * i + 2)[0]
        longueur = min(bornes[i + 1] - bornes[i], TEXTE_MAX)
        if longueur <= 0:
            continue
        if fc & 0x40000000:
            place = (fc & 0x3FFFFFFF) // 2
            morceaux.append(corps[place : place + longueur].decode("cp1252", "replace"))
        else:
            morceaux.append(corps[fc : fc + 2 * longueur].decode("utf-16-le", "replace"))
    texte = "".join(morceaux)[:TEXTE_MAX].replace("\x07", "\t").replace("\x0b", "\n")
    # Un champ s'écrit \x13 commande \x14 résultat \x15 : seul le résultat se lit.
    texte = re.sub(r"\x13[^\x13-\x15]*\x14|\x13[^\x13-\x15]*\x15|\x15", "", texte)
    return texte.replace("\r", "\n")


def _texte_ppt(o: object) -> str:
    """Les atomes de texte d'un .ppt (MS-PPT), dans l'ordre du fichier."""
    flux = o.openstream("PowerPoint Document").read(4 * XML_MAX)
    morceaux, pile = [], [(0, len(flux))]
    while pile and len(morceaux) < 20_000:
        ou, fin = pile.pop()
        if ou + 8 > fin:
            continue
        version, genre, taille = struct.unpack_from("<HHI", flux, ou)
        apres = min(ou + 8 + taille, fin)
        pile.append((apres, fin))
        if version & 15 == 15:
            # 1016 est le modèle des diapositives, qui ne contient que des consignes.
            if genre != 1016:
                pile.append((ou + 8, apres))
        elif genre == 4000:
            morceaux.append(flux[ou + 8 : apres].decode("utf-16-le", "replace"))
        elif genre == 4008:
            morceaux.append(flux[ou + 8 : apres].decode("cp1252", "replace"))
    return "\n".join(morceaux).replace("\r", "\n")[:TEXTE_MAX]


def _texte_xls(chemin: Path) -> str:
    import xlrd

    def morceaux() -> Iterator[str]:
        with xlrd.open_workbook(chemin, on_demand=True, logfile=io.StringIO()) as c:
            for feuille in c.sheets():
                for ligne in range(feuille.nrows):
                    valeurs = [str(x) for x in feuille.row_values(ligne) if x != ""]
                    if valeurs:
                        yield "\t".join(valeurs) + "\n"

    return _assembler(morceaux())


def ole(nature: str) -> Callable[[Path], dict]:
    def lire(chemin: Path) -> dict:
        import olefile

        with olefile.OleFileIO(chemin) as o:
            lu = _ole_infos(o)
            try:
                if nature == "doc":
                    lu["texte"] = _texte_doc(o)
                elif nature == "ppt":
                    lu["texte"] = _texte_ppt(o)
                elif nature == "xls":
                    lu["texte"] = _texte_xls(chemin)
                elif nature == "chiffre":
                    lu["protege"] = True
            except Illisible:
                lu["protege"] = True
            except Exception as e:
                # Le texte est abîmé ; les informations du document restent utiles.
                lu["protege"] = "encrypt" in str(e).lower() or None
        return lu

    return lire


# --- PDF, RTF, page web, texte ---


def pdf(chemin: Path) -> dict:
    import pypdf

    with warnings.catch_warnings(), chemin.open("rb") as f:
        warnings.simplefilter("ignore")
        lecteur = pypdf.PdfReader(f, strict=False)
        if lecteur.is_encrypted and not lecteur.decrypt(""):
            return {"protege": True}
        m = lecteur.metadata

        def champ(nom: str) -> object:
            try:
                return getattr(m, nom) if m else None
            except Exception:
                return None

        def morceaux() -> Iterator[str]:
            for page in itertools.islice(lecteur.pages, PAGES_MAX):
                try:
                    yield (page.extract_text() or "") + "\n"
                except Exception:
                    # Une page abîmée n'empêche pas de lire les suivantes.
                    yield "\n"

        adresses = []
        for page in itertools.islice(lecteur.pages, PAGES_MAX):
            try:
                for a in page.get("/Annots") or []:
                    action = a.get_object().get("/A") or {}
                    if "/URI" in action:
                        adresses.append(str(action["/URI"]))
            except Exception:  # noqa: S112
                continue
        logiciel = " / ".join(str(x) for x in (champ("creator"), champ("producer")) if x)
        return {
            "auteur": champ("author"), "titre": champ("title") or champ("subject"),
            "logiciel": logiciel or None, "cree_le": champ("creation_date"),
            "modifie_le": champ("modification_date"), "pages": len(lecteur.pages),
            "liens": adresses[:100], "texte": _assembler(morceaux()),
        }  # fmt: skip


def lire_rtf(chemin: Path) -> dict:
    contenu = chemin.open("rb").read(TEXTE_MAX * 20)

    def info(mot: bytes) -> str | None:
        m = re.search(rb"\{\\" + mot + rb" ([^{}]{1,500})\}", contenu)
        return rtf(b"{" + m.group(1) + b"}") if m else None

    def quand(mot: bytes) -> datetime | None:
        m = re.search(
            rb"\\" + mot + rb"\\yr(\d{4})\\mo(\d+)\\dy(\d+)(?:\\hr(\d+))?(?:\\min(\d+))?", contenu
        )
        try:
            return datetime(*(int(x or 0) for x in m.groups()), tzinfo=UTC) if m else None
        except ValueError:
            return None

    return {
        "auteur": info(b"author"), "modifie_par": info(b"operator"), "titre": info(b"title"),
        "societe": info(rb"\*\\company"), "cree_le": quand(b"creatim"),
        "modifie_le": quand(b"revtim"), "texte": rtf(contenu),
    }  # fmt: skip


def page_web(chemin: Path) -> dict:
    contenu = decoder(chemin.open("rb").read(TEXTE_MAX * 20))
    titre = re.search(r"<title[^>]*>(.*?)</title>", contenu, re.I | re.S)
    texte, adresses = html(contenu)
    return {"titre": titre and titre.group(1), "texte": texte, "liens": adresses[:100]}


def texte(chemin: Path) -> dict:
    return {"texte": decoder(chemin.open("rb").read(TEXTE_MAX * 2))}


# --- Images ---


def _degres(valeurs: object, signe: str) -> float | None:
    try:
        d, m, s = (float(x) for x in valeurs)
        total = d + m / 60 + s / 3600
    except (TypeError, ValueError, ZeroDivisionError):
        return None
    if not total == total or total > 180:
        return None
    return round(-total if signe in ("S", "W") else total, 6)


def image(chemin: Path) -> dict:
    import PIL.Image

    # Une bombe de pixels n'est jamais décodée : seuls les en-têtes sont lus.
    PIL.Image.MAX_IMAGE_PIXELS = None
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with PIL.Image.open(chemin) as i:
            lu: dict = {"dimensions": f"{i.width} × {i.height}"}
            exif = i.getexif()
    detail, gps = exif.get_ifd(0x8769), exif.get_ifd(0x8825)

    def t(v: object) -> str | None:
        return propre(decoder(v) if isinstance(v, bytes) else str(v)) if v else None

    prise = t(detail.get(0x9003)) or t(detail.get(0x9004))
    date = None
    try:
        if prise:
            date = datetime.strptime(prise[:19], "%Y:%m:%d %H:%M:%S")  # noqa: DTZ007
            decalage = t(detail.get(0x9011))
            if decalage:
                date = datetime.fromisoformat(f"{date.isoformat()}{decalage}")
    except ValueError:
        date = None
    latitude = _degres(gps.get(2), str(gps.get(1)))
    longitude = _degres(gps.get(4), str(gps.get(3)))
    lu |= {
        "appareil": " ".join(dict.fromkeys(x for x in (t(exif.get(271)), t(exif.get(272))) if x))
        or None,
        "logiciel": t(exif.get(305)), "auteur": t(exif.get(315)), "titre": t(exif.get(270)),
        "cree_le": date, "heure_locale": (date is not None and date.tzinfo is None) or None,
        "position": f"{latitude}, {longitude}" if latitude is not None and longitude is not None
        and (latitude or longitude) else None,
    }  # fmt: skip
    return lu


def liste_apple(chemin: Path) -> dict:
    """Une liste de propriétés Apple, en texte."""
    if chemin.stat().st_size > 32 * 1024**2:
        raise Illisible("liste de propriétés trop grosse")
    try:
        lu = plistlib.loads(chemin.read_bytes())
        return {"texte": json.dumps(lu, ensure_ascii=False, indent=1, default=str)[:200_000]}
    except Exception as e:
        raise Illisible("liste de propriétés abîmée") from e


LECTEURS: dict[str, Callable[[Path], dict]] = {
    "docx": docx, "pptx": pptx, "xlsx": xlsx, "xps": xps,
    **dict.fromkeys(("odt", "ods", "odp"), opendocument),
    **{x: ole(x) for x in ("doc", "xls", "ppt", "chiffre", "ole")},
    "snt": pense_betes, "plum": pense_betes_10, "pdf": pdf, "rtf": lire_rtf, "html": page_web,
    "plist": liste_apple,
    "svg": texte, "xml": texte, "texte": texte,
    **dict.fromkeys(("jpeg", "png", "gif", "tiff", "bmp", "webp", "psd"), image),
}  # fmt: skip


def fiche(lu: dict) -> tuple[dict, datetime | None, str | None, str]:
    """Les champs communs d'un document, sa date principale et son texte entier."""
    corps = paragraphes(str(lu.pop("texte", None) or ""))
    dates = {k: lu.get(k) for k in ("modifie_le", "cree_le", "imprime_le")}
    for k, v in dates.items():
        lu[k] = iso(v) if isinstance(v, datetime) else None
    liens = lu.pop("liens", None) or []
    donnees = {k: propre(v) if isinstance(v, str) else v for k, v in lu.items()}
    donnees["liens"] = "\n".join(x for x in map(propre, liens[:100]) if x)[:20_000] or None
    for champ, type_date in (("modifie_le", "modification"), ("cree_le", "creation")):
        if donnees[champ]:
            return donnees, dates[champ], type_date, corps
    return donnees, None, None, corps
