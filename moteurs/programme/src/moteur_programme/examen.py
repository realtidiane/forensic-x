"""Lit l'identité d'un fichier, le compare aux règles YARA et relève ses textes utiles.

Lancé à part, avec un délai : un fichier piégé peut bloquer ou épuiser une bibliothèque. Le fichier
est lu, jamais lancé."""

import hashlib
import json
import math
import re
import sys
import warnings
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import pefile
import yara_x

warnings.filterwarnings("ignore")
TEXTES_MAX = 5_000
TEXTE_MAX = 1_000
ENDROITS_MAX = 10
DELAI_YARA = 300
ARCHITECTURES = {
    0x14C: "x86, 32 bits", 0x8664: "x86, 64 bits", 0x1C0: "ARM, 32 bits", 0x1C4: "ARM, 32 bits",
    0xAA64: "ARM, 64 bits",
}  # fmt: skip
MACHINES_ELF = {3: "x86", 62: "x86", 40: "ARM", 183: "ARM"}
ASCII = re.compile(rb"[\x20-\x7e]{6,2000}")
UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){6,2000}")
NOMBRE = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
# Ce qui oriente une enquête. Le reste des textes n'est pas rendu.
UTILES = {
    "adresse web": re.compile(
        r"(?:https?|ftp)://[\w.\-\[\]:]{3,200}[^\s\"'<>]{0,500}", re.IGNORECASE
    ),
    "adresse IP": re.compile(
        rf"(?<![\d.])(?:{NOMBRE}\.){{3}}{NOMBRE}(?::\d{{1,5}})?(?![\d.])"
    ),
    "clé de registre": re.compile(
        r"(?:HKEY_[A-Z_]{4,20}|HKLM|HKCU|SOFTWARE|SYSTEM\\CurrentControlSet)\\[^\r\n\"]{3,300}",
        re.IGNORECASE,
    ),
    "chemin": re.compile(r"(?:[A-Za-z]:\\|%\w{3,30}%\\|\\\\[\w.$-]{1,60}\\)[^\r\n\"<>|*?]{3,300}"),
    "commande": re.compile(
        r"\b(?:cmd(?:\.exe)? /c|powershell|schtasks|net user|net localgroup|vssadmin|bcdedit|wmic"
        r"|reg add|rundll32|regsvr32|certutil|bitsadmin|netsh)\b[^\r\n]{0,300}",
        re.IGNORECASE,
    ),
    "adresse électronique": re.compile(
        r"\b[\w.+-]{2,60}@[\w-]{2,60}\.[a-z]{2,10}\b", re.IGNORECASE
    ),
}  # fmt: skip
# Écrites par les compilateurs et les certificats dans la plupart des programmes.
BANALES = re.compile(
    r"https?://(?:[\w-]+\.)*(?:microsoft\.com|w3\.org|xmlsoap\.org|digicert\.com|verisign\.com"
    r"|globalsign\.(?:com|net)|sectigo\.com|comodoca\.com|usertrust\.com|thawte\.com|symcb\.com"
    r"|symauth\.com|openxmlformats\.org|purl\.org|adobe\.com)(?![\w.-])",
    re.IGNORECASE,
)


def reconnaitre(contenu: bytes) -> str:
    if contenu[:2] == b"MZ":
        return "PE"
    for debut, nom in (
        (b"\x7fELF", "ELF"), (b"%PDF-", "PDF"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Office ancien"),
        (b"{\\rtf", "RTF"), (b"#!", "script"), (b"\xca\xfe\xba\xbe", "Java ou macOS"),
        (b"\xcf\xfa\xed\xfe", "macOS"), (b"\x4c\x00\x00\x00\x01\x14\x02\x00", "raccourci Windows"),
        (b"PK\x03\x04", "archive ou document Office"),
    ):  # fmt: skip
        if contenu.startswith(debut):
            return nom
    return "texte" if contenu and b"\0" not in contenu[:4096] else "inconnu"


def entropie(contenu: bytes) -> float:
    total = len(contenu)
    return -sum(n / total * math.log2(n / total) for n in Counter(contenu).values()) if total else 0


def _texte(valeur: bytes | None) -> str | None:
    texte = (valeur or b"").decode("utf-8", errors="replace").strip("\0 ")
    return texte[:300] or None


def _version(pe: pefile.PE) -> dict:
    noms = {}
    for groupe in getattr(pe, "FileInfo", None) or []:
        for bloc in groupe:
            for table in getattr(bloc, "StringTable", None) or []:
                noms |= {k.decode(errors="replace"): _texte(v) for k, v in table.entries.items()}
    return {
        "nom_d_origine": noms.get("OriginalFilename"), "editeur_annonce": noms.get("CompanyName"),
        "description_annoncee": noms.get("FileDescription"),
    }  # fmt: skip


def _pdb(pe: pefile.PE) -> str | None:
    for entree in getattr(pe, "DIRECTORY_ENTRY_DEBUG", None) or []:
        if nom := _texte(getattr(entree.entry, "PdbFileName", None)):
            return nom
    return None


def lire_pe(contenu: bytes) -> dict:
    pe = pefile.PE(data=contenu, fast_load=True)
    dossiers = ("IMPORT", "RESOURCE", "DEBUG", "COM_DESCRIPTOR", "SECURITY")
    numeros = [pefile.DIRECTORY_ENTRY[f"IMAGE_DIRECTORY_ENTRY_{n}"] for n in dossiers]
    pe.parse_data_directories(directories=numeros)
    place = {n: pe.OPTIONAL_HEADER.DATA_DIRECTORY[i] for n, i in zip(dossiers, numeros, strict=True)
             if i < len(pe.OPTIONAL_HEADER.DATA_DIRECTORY)}  # fmt: skip
    present = {n: bool(d.VirtualAddress) for n, d in place.items()}
    # Un programme compressé ou chiffré cache son contenu : son code ressemble à du hasard, ou sa
    # place est vide dans le fichier et ne se remplit qu'au lancement.
    serrees = [
        _texte(s.Name) or "sans nom" for s in pe.sections
        if s.Characteristics & 0x20000000
        and (entropie(s.get_data()) > 7.2 or (not s.SizeOfRawData and s.Misc_VirtualSize >= 4096))
    ]  # fmt: skip
    try:
        date = datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, UTC).isoformat()
    except (OverflowError, ValueError, OSError):
        date = None
    return {
        "genre": "programme .NET" if present.get("COM_DESCRIPTOR") else
                 "bibliothèque Windows" if pe.is_dll() else
                 "pilote Windows" if pe.is_driver() else "programme Windows",
        "architecture": ARCHITECTURES.get(pe.FILE_HEADER.Machine), "date_annoncee": date,
        "imphash": pe.get_imphash() or None, "pdb": _pdb(pe),
        "signature": "présente, non vérifiée" if present.get("SECURITY") else "absente",
        "compresse": ", ".join(serrees) or None,
    } | _version(pe)  # fmt: skip


def lire_elf(contenu: bytes) -> dict:
    ordre = "big" if contenu[5:6] == b"\x02" else "little"
    famille = MACHINES_ELF.get(int.from_bytes(contenu[18:20], ordre), "autre")
    bits = 64 if contenu[4:5] == b"\x02" else 32
    return {"genre": "programme Linux", "architecture": f"{famille}, {bits} bits"}


def chercher_textes(contenu: bytes) -> list[dict]:
    trouves: dict[tuple[str, str], int] = {}
    for motif, codage, largeur in ((ASCII, "ascii", 1), (UTF16, "utf-16-le", 2)):
        for m in motif.finditer(contenu):
            texte = m.group().decode(codage)
            for nature, utile in UTILES.items():
                for t in utile.finditer(texte):
                    if nature == "adresse web" and BANALES.match(t.group()):
                        continue
                    # « version="1.1.0.14" » n'est pas une adresse.
                    avant = texte[max(t.start() - 15, 0) : t.start()].lower()
                    if nature == "adresse IP" and "version" in avant:
                        continue
                    trouve = t.group()[:TEXTE_MAX]
                    if nature == "adresse web":
                        # La ponctuation du code ou de la phrase autour n'en fait pas partie.
                        trouve = trouve.rstrip("\\.,;" if "(" in trouve else "\\.,;)")
                    cle = nature, trouve
                    if len(trouves) < TEXTES_MAX:
                        trouves.setdefault(cle, m.start() + t.start() * largeur)
    return [{"nature": n, "texte": t, "position": p} for (n, t), p in trouves.items()]


def comparer(contenu: bytes, regles: Path) -> list[dict]:
    with regles.open("rb") as f:
        lecteur = yara_x.Scanner(yara_x.Rules.deserialize_from(f))
    lecteur.set_timeout(DELAI_YARA)
    trouvees = []
    for regle in lecteur.scan(contenu).matching_rules:
        meta = dict(regle.metadata)
        endroits = sorted({m.offset for p in regle.patterns for m in p.matches})
        trouvees.append({
            "regle": regle.identifier, "description": meta.get("description"),
            "auteur": meta.get("author"), "reference": meta.get("reference"),
            "source": meta.get("source_url"), "licence": meta.get("license_url"),
            "score": meta.get("score"), "nombre": len(endroits),
            "endroits": ", ".join(hex(x) for x in endroits[:ENDROITS_MAX]) or None,
        })  # fmt: skip
    return sorted(trouvees, key=lambda r: (-(r["score"] or 0), r["regle"]))


def examiner(contenu: bytes, regles: Path) -> dict:
    forme = reconnaitre(contenu)
    fiche = {
        "sha256": hashlib.sha256(contenu).hexdigest(),
        "sha1": hashlib.sha1(contenu, usedforsecurity=False).hexdigest(),
        "md5": hashlib.md5(contenu, usedforsecurity=False).hexdigest(),
        "octets": len(contenu), "genre": forme, "entropie": round(entropie(contenu), 2),
    }  # fmt: skip
    defaut = None
    if forme in ("PE", "ELF"):
        try:
            fiche |= lire_pe(contenu) if forme == "PE" else lire_elf(contenu)
        except (pefile.PEFormatError, AttributeError, ValueError, IndexError):
            defaut = "son en-tête est abîmé"
            fiche["genre"] = "programme abîmé"
    return {
        "forme": forme if not defaut else "abîmé", "defaut": defaut, "fiche": fiche,
        "regles": comparer(contenu, regles), "textes": chercher_textes(contenu),
    }  # fmt: skip


if __name__ == "__main__":
    json.dump(examiner(Path(sys.argv[1]).read_bytes(), Path(sys.argv[2])), sys.stdout)
