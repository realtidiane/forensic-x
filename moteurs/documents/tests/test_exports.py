"""Exports de comptes et de téléphones, aux formats vus dans les cas publics de Magnet."""

import io
import json
import sqlite3
import tarfile
import zlib

import pytest
from test_moteur import lire  # noqa: F401

from moteur_documents.echange import Echec
from moteur_documents.exports import _quand

ACTIVITE = """<html><body><div class="mdl-grid">{}</div></body></html>"""
CASE = (
    '<div class="outer-cell mdl-cell"><div><p class="mdl-typography--title">Search<br></p></div>'
    '<div class="content-cell mdl-typography--body-1">Searched for <a href="https://g.test/?q=a&amp;'
    'b=1">effacer un disque</a><br>Mar 8, 2021, 8:01:57 PM EDT</div></div>'
)


@pytest.mark.parametrize(
    ("texte", "lu"),
    [
        ("Mar 8, 2021, 8:02:12 PM EDT", "2021-03-09T00:02:12"),
        ("Dec 4, 2018, 12:14:06 AM UTC", "2018-12-04T00:14:06"),
        ("8 mars 2021, 20:02:12 UTC+01:00", "2021-03-08T19:02:12"),
        ("8 févr. 2021 à 20:02:12 GMT", "2021-02-08T20:02:12"),
        ("8 août 2021, 20:02:12 CEST", "2021-08-08T18:02:12"),
        # Un fuseau inconnu ou une date impossible : mieux vaut aucune date qu'une date fausse.
        ("Mar 8, 2021, 8:02:12 PM IRKT", None),
        ("Feb 31, 2021, 8:02:12 PM UTC", None),
        ("Deleted video", None),
    ],
)
def test_dates_de_google(texte, lu):
    from datetime import UTC

    quand = _quand(texte)
    assert (quand and quand.astimezone(UTC).isoformat()[:19]) == lu


def test_activite_google(lire):  # noqa: F811
    lu = lire("MyActivity.html", ACTIVITE.replace("{}", CASE * 2).encode())
    (a, _) = lu["visite_web"]
    d = a["donnees"]
    assert (a["date"][:19], d["adresse"]) == ("2021-03-09T00:01:57", "https://g.test/?q=a&b=1")
    assert (d["titre"], d["navigateur"]) == (
        "Searched for effacer un disque", "Activité Google : Search",
    )  # fmt: skip
    faits = [{"header": "Maps", "title": "Itinéraire", "time": "2021-03-08T10:00:00.5Z"}, 3]
    lu = lire("MyActivity.json", json.dumps(faits).encode())
    assert lu["visite_web"][0]["date"].startswith("2021-03-08T10:00:00")


def test_une_page_web_reste_un_document(lire):  # noqa: F811
    lu = lire("page.html", b"<html><body>mdl-grid sans activite</body></html>")
    assert list(lu) == ["document"]


def test_agenda(lire):  # noqa: F811
    lu = lire("a.ics", (
        b"BEGIN:VCALENDAR\r\nX-WR-CALNAME:awa\r\nBEGIN:VEVENT\r\n"
        b"DTSTART;TZID=Africa/Dakar:20260311T103000\r\nDTEND:20260311T113000Z\r\n"
        b"SUMMARY:Remise\\, au ca\r\n f\xc3\xa9\r\nLOCATION:Dakar\r\n"
        b"ORGANIZER;CN=\"Awa: chef\":mailto:awa@exemple.test\r\n"
        b"ATTENDEE:mailto:moussa@exemple.test\r\n"
        b"BEGIN:VALARM\r\nSUMMARY:rappel\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    ))  # fmt: skip
    ((c,),) = lu.values()
    d = c["donnees"]
    assert (c["type"], c["date"][:19], d["genre"]) == (
        "courriel",
        "2026-03-11T10:30:00",
        "rendez-vous",
    )
    assert (d["sujet"], d["de"], d["a"]) == (
        "Remise, au café",
        "awa@exemple.test",
        "moussa@exemple.test",
    )
    assert "Lieu : Dakar" in d["texte"]


def test_sauvegardes_android(lire, tmp_path):  # noqa: F811
    sms = [{"address": "775550000", "body": "Bonjour", "date": "1541098276891", "type": "1"}, "x"]
    base = tmp_path / "agenda"
    c = sqlite3.connect(base)
    c.executescript("""
        CREATE TABLE Calendars(_id INTEGER, name TEXT);
        CREATE TABLE Events(title TEXT, dtstart INTEGER, dtend INTEGER,
            calendar_id INTEGER, deleted INTEGER);
        INSERT INTO Calendars VALUES (1, 'Travail');
        INSERT INTO Events VALUES ('Réunion', 1541098276000, NULL, 1, 0);
        CREATE TABLE acquired_contacts(DisplayName TEXT, PhoneNumbers TEXT,
            Emails TEXT, Notes TEXT);
        INSERT INTO acquired_contacts VALUES ('Moussa', 'Home:77', '', '');
    """)
    c.close()
    f = io.BytesIO()
    with tarfile.open(fileobj=f, mode="w") as t:
        for nom, contenu in (
            ("apps/com.android.providers.telephony/d_f/000000_sms_backup",
             zlib.compress(json.dumps(sms).encode())),
            ("apps/com.android.providers.calendar/db/calendar.db", base.read_bytes()),
        ):  # fmt: skip
            fiche = tarfile.TarInfo(nom)
            fiche.size = len(contenu)
            t.addfile(fiche, io.BytesIO(contenu))
    lu = lire("a.ab", b"ANDROID BACKUP\n5\n1\nnone\n" + zlib.compress(f.getvalue()))
    (m,), (e,), (qui,) = lu["message"], lu["courriel"], lu["contact"]
    assert (m["donnees"]["sens"], m["donnees"]["texte"], m["date"][:10]) == (
        "reçu",
        "Bonjour",
        "2018-11-01",
    )
    assert (e["donnees"]["sujet"], e["donnees"]["dossier"]) == ("Réunion", "Travail")
    assert qui["donnees"]["nom"] == "Moussa"
    with pytest.raises(Echec, match="mot de passe"):
        lire("b.ab", b"ANDROID BACKUP\n5\n1\nAES-256\nabcd")
