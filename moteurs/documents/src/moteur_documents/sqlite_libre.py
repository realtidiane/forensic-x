"""Retrouve des lignes effacées d'une base SQLite, encore dans ses zones libres.

Une ligne effacée reste dans sa page tant que rien ne s'écrit par-dessus. SQLite n'en abîme que les
quatre premiers octets, où sont surtout sa longueur et son numéro. Les lignes retrouvées sont
rangées dans une base neuve, lue ensuite comme la première : une ligne ne compte que si tous ses
champs ont un genre que sa table accepte et si ses textes sont lisibles."""

import contextlib
import sqlite3
import struct
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

ENTETE = b"SQLite format 3\0"
OCTETS_MAX = 2 * 1024**3
LIBRE_MAX = 24 * 1024**2
DUREE_MAX = 60
LIGNES_MAX = 20_000
COPIEES_MAX = 200_000
TAILLES = (0, 1, 2, 3, 4, 6, 8, 8, 0, 0)


@dataclass
class Table:
    nom: str
    colonnes: list[str]
    # « entier », « reel », « texte » ou « tout », et « cle » pour le numéro de la ligne.
    genres: list[str]
    racine: int
    lignes: list[tuple] = field(default_factory=list)


def _genre(declare: str) -> str:
    """Le genre qu'une colonne accepte, d'après les règles de SQLite."""
    d = declare.upper()
    if "INT" in d or any(x in d for x in ("BOOL", "DATE", "TIME", "NUM", "DEC")):
        return "entier"
    if any(x in d for x in ("CHAR", "CLOB", "TEXT")):
        return "texte"
    if any(x in d for x in ("REAL", "FLOA", "DOUB")):
        return "reel"
    return "tout"


def _tables(c: sqlite3.Connection) -> list[Table]:
    trouvees = []
    lu = c.execute("SELECT name, rootpage, sql FROM sqlite_master WHERE type='table'").fetchall()
    for nom, racine, sql in lu[:500]:
        if not racine or "WITHOUT ROWID" in (sql or "").upper() or nom.startswith("sqlite_"):
            continue
        cite = nom.replace('"', '""')
        infos = c.execute(f'PRAGMA table_info("{cite}")').fetchall()
        cles = [i for i in infos if i[5]]
        genres = [
            "cle" if i[5] and len(cles) == 1 and i[2].upper() == "INTEGER" else _genre(i[2])
            for i in infos
        ]
        if 3 <= len(infos) <= 200:
            trouvees.append(Table(nom, [i[1] for i in infos], genres, racine))
    return trouvees


def _varint(d: bytes, i: int) -> tuple[int, int]:
    n = 0
    for k in range(8):
        x = d[i + k]
        n = n << 7 | x & 0x7F
        if x < 0x80:
            return n, i + k + 1
    return n << 8 | d[i + 8], i + 9


def _accepte(genre: str, serie: int) -> bool:
    if serie in (10, 11):
        return False
    if serie == 0:
        return True
    if genre == "cle":
        return False
    if genre == "entier":
        return serie <= 9
    if genre == "reel":
        return serie <= 9
    if genre == "texte":
        return serie >= 13 and serie % 2 == 1
    return True


def _taille(serie: int) -> int:
    return TAILLES[serie] if serie < 10 else (serie - 12) // 2


def _valeur(serie: int, octets: bytes) -> object:
    if serie == 0:
        return None
    if serie <= 6:
        return int.from_bytes(octets, "big", signed=True)
    if serie == 7:
        return struct.unpack(">d", octets)[0]
    if serie <= 9:
        return serie - 8
    if serie % 2 == 0:
        return bytes(octets)
    texte = octets.decode("utf-8")
    if any(ord(x) < 32 and x not in "\t\r\n" for x in texte):
        raise ValueError
    return texte


def _ligne(
    d: bytes, types: int, table: Table, connus: int, fin_du_trou: int | None = None
) -> tuple[list, int] | None:
    """Une ligne dont les genres des colonnes commencent à « types », à partir de la colonne
    « connus ». La taille d'une première colonne perdue se déduit de celle du trou. Rend ses valeurs
    et sa fin."""
    i, series = types, []
    for genre in table.genres[connus:]:
        serie, i = _varint(d, i)
        if not _accepte(genre, serie):
            return None
        series.append(serie)
    valeurs, lettres = [None] * connus, 0
    if fin_du_trou is not None:
        taille = fin_du_trou - i - sum(map(_taille, series))
        if not 0 <= taille < len(d) or table.genres[0] not in ("texte", "tout"):
            return None
        valeurs[0] = _valeur(13 + 2 * taille, d[i : i + taille])
        i += taille
    for serie in series:
        fin = i + _taille(serie)
        if fin > len(d):
            return None
        valeurs.append(_valeur(serie, d[i:fin]))
        lettres += len(valeurs[-1]) if isinstance(valeurs[-1], str) else 0
        i = fin
    # Trois lettres et deux champs remplis : au-dessous, le hasard en trouve partout.
    if lettres < 3 or sum(v is not None for v in valeurs) < max(2, len(valeurs) // 4):
        return None
    return valeurs, i


def _essayer(d: bytes, debut: int, table: Table) -> tuple[list, int | None, int] | None:
    """La ligne qui commence ici : valeurs, numéro, fin."""
    with contextlib.suppress(IndexError, ValueError):
        # Ligne intacte : sa longueur annoncée doit tomber juste.
        longueur, i = _varint(d, debut)
        numero, entete = _varint(d, i)
        taille, types = _varint(d, entete)
        if len(table.genres) < taille <= 4 * len(table.genres) + 9 and (
            lu := _ligne(d, types, table, 0)
        ):
            if lu[1] - entete == longueur:
                return lu[0], numero, lu[1]
    # Quatre premiers octets perdus : longueur (1 ou 2), numéro (1 à 5) et taille de l'en-tête (1).
    for avant in range(3, 9):
        perdus = max(4 - avant, 0)
        with contextlib.suppress(IndexError, ValueError):
            if avant > 4 and d[debut + avant - 1] <= len(table.genres):
                # La taille de l'en-tête est lisible : elle compte au moins un octet par colonne.
                continue
            # SQLite a écrit la taille du trou à la place des octets perdus.
            trou = debut + struct.unpack_from(">H", d, debut + 2)[0]
            sans_cle = perdus and table.genres[0] != "cle"
            if lu := _ligne(d, debut + avant + perdus, table, perdus, trou if sans_cle else None):
                return lu[0], None, lu[1]
    return None


def _feuilles(lire: object, racine: int) -> Iterator[tuple[int, bytes]]:
    pile, vues = [racine], set()
    while pile:
        numero = pile.pop()
        if numero in vues:
            continue
        vues.add(numero)
        page = lire(numero)
        o = 100 if numero == 1 else 0
        if len(page) < o + 8:
            continue
        if page[o] == 5:
            cellules = struct.unpack_from(">H", page, o + 3)[0]
            pile.append(struct.unpack_from(">I", page, o + 8)[0])
            for k in range(cellules):
                place = struct.unpack_from(">H", page, o + 12 + 2 * k)[0]
                if place + 4 <= len(page):
                    pile.append(struct.unpack_from(">I", page, place)[0])
        elif page[o] == 13:
            yield numero, page


def _zones(page: bytes, o: int) -> Iterator[bytes]:
    """Les zones libres d'une page : les trous laissés par des lignes, puis le milieu."""
    bloc, cellules, contenu = struct.unpack_from(">HHH", page, o + 1)
    vus = set()
    while bloc and bloc + 4 <= len(page) and bloc not in vus:
        vus.add(bloc)
        suivant, taille = struct.unpack_from(">HH", page, bloc)
        yield page[bloc : bloc + taille]
        bloc = suivant
    yield page[o + 8 + 2 * cellules : contenu or 65536]


def _libres(lire: object, premiere: int) -> Iterator[bytes]:
    """Les pages rendues par SQLite à sa réserve."""
    vues = set()
    while premiere and premiere not in vues:
        vues.add(premiere)
        page = lire(premiere)
        if len(page) < 8:
            return
        suivante, nombre = struct.unpack_from(">II", page)
        for k in range(min(nombre, len(page) // 4 - 2)):
            yield lire(struct.unpack_from(">I", page, 8 + 4 * k)[0])
        premiere = suivante


def _fouiller(zone: bytes, tables: list[Table], fin: float) -> None:
    i = 0
    while i + 8 < len(zone):
        if zone[i] == 0 and not any(zone[i : i + 64]):
            i += 56
            continue
        for table in tables:
            if lu := _essayer(zone, i, table):
                valeurs, numero, suite = lu
                if "cle" in table.genres:
                    valeurs[table.genres.index("cle")] = numero
                if len(table.lignes) < LIGNES_MAX:
                    table.lignes.append(tuple(valeurs))
                i = suite - 1
                break
        i += 1
        if time.monotonic() > fin:
            return


def recuperer(base: Path, cible: Path) -> int:
    """Écrit les lignes retrouvées dans « cible », avec les tables voisines. Rend leur nombre."""
    if base.stat().st_size > OCTETS_MAX:
        return 0
    with base.open("rb") as f, contextlib.closing(_ouvrir(base)) as c:
        entete = f.read(100)
        if not entete.startswith(ENTETE) or struct.unpack_from(">I", entete, 56)[0] != 1:
            return 0
        taille = struct.unpack_from(">H", entete, 16)[0]
        taille = 65536 if taille == 1 else taille
        utile = taille - entete[20]

        def lire(numero: int) -> bytes:
            f.seek((numero - 1) * taille)
            return f.read(utile) if numero > 0 else b""

        tables = _tables(c)
        fin, reste = time.monotonic() + DUREE_MAX, LIBRE_MAX
        for t in tables:
            for numero, page in _feuilles(lire, t.racine):
                for zone in _zones(page, 100 if numero == 1 else 0):
                    reste -= len(zone)
                    if reste > 0:
                        _fouiller(zone, [t], fin)
        for page in _libres(lire, struct.unpack_from(">I", entete, 32)[0]):
            reste -= len(page)
            if reste > 0:
                _fouiller(page, tables, fin)
        return _ranger(c, tables, cible)


def _ouvrir(base: Path) -> sqlite3.Connection:
    c = sqlite3.connect(f"file:{base}?mode=ro&immutable=1", uri=True)
    c.execute("PRAGMA trusted_schema = OFF")
    c.text_factory = lambda x: x.decode("utf-8", "replace")
    return c


def _ranger(c: sqlite3.Connection, tables: list[Table], cible: Path) -> int:
    total = 0
    for t in tables:
        if not t.lignes:
            continue
        sauf = [i for i, g in enumerate(t.genres) if g != "cle"]
        nom = t.nom.replace('"', '""')
        gardees = {
            tuple(x[i] for i in sauf)
            for x in c.execute(f'SELECT * FROM "{nom}" LIMIT {LIGNES_MAX * 50}')  # noqa: S608
        }
        uniques = {tuple(x[i] for i in sauf): x for x in t.lignes}
        t.lignes = [x for cle, x in uniques.items() if cle not in gardees]
        total += len(t.lignes)
    if not total:
        return 0
    with contextlib.closing(sqlite3.connect(cible)) as n:
        for t in tables:
            nom = t.nom.replace('"', '""')
            colonnes = ", ".join('"' + x.replace('"', '""') + '"' for x in t.colonnes)
            n.execute(f'CREATE TABLE "{nom}" ({colonnes})')
            lignes = t.lignes or c.execute(
                f'SELECT * FROM "{nom}" LIMIT {COPIEES_MAX}'  # noqa: S608
            )
            n.executemany(
                f'INSERT INTO "{nom}" VALUES ({", ".join("?" * len(t.colonnes))})',  # noqa: S608
                lignes,
            )
        n.commit()
    return total
