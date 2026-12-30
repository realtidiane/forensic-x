import pytest
from conftest import AFFAIRE, constat

from forensicx_noyau.question import INDICES, dates, traduire
from forensicx_noyau.resultats import TypeConstat


@pytest.mark.parametrize(
    ("question", "du", "au"),
    [
        ("Fichiers effacés le 12 mars 2026", "2026-03-12T00:00", "2026-03-13T00:00"),
        ("entre le 1er et le 3 avril 2026", "2026-04-01T00:00", "2026-04-04T00:00"),
        ("du 30 mars au 2 avril 2026", "2026-03-30T00:00", "2026-04-03T00:00"),
        ("du 30 au 2 avril 2026", "2026-03-30T00:00", "2026-04-03T00:00"),
        ("le 12/03/2026 entre 3h20 et 3h40", "2026-03-12T03:20", "2026-03-12T03:40"),
        ("le 2026-03-12 après 22h", "2026-03-12T22:00", None),
        ("avant le 5 mai 2026", None, "2026-05-05T00:00"),
        ("le 31 février 2026", None, None),
        ("depuis hier", None, None),
    ],
)
def test_dates(question, du, au):
    assert dates(question)[:2] == (du, au)


@pytest.mark.parametrize(
    ("question", "types", "recherche"),
    [
        ("Alertes « facture mars.docm »", ["alerte"], "facture mars.docm"),
        ("Alertes Cobalt Strike", ["alerte"], "Cobalt Strike"),
        ("Quelles tâches planifiées lancent powershell ?", ["tache_planifiee"], "powershell"),
        ("psexec a-t-il été lancé sur ce poste ?", ["execution_programme"], "psexec"),
        # Un mot ordinaire ne filtre rien.
        ("Les fichiers effacés", ["changement_fichier"], ""),
        ("Quels fichiers ont été téléchargés ?", ["telechargement_web"], ""),
        ("Quelles techniques ATT&CK le programme emploie-t-il ?", ["capacite"], ""),
        ("Les courriels effacés", ["courriel"], ""),
        ("Quels documents ont été ouverts ?", ["fichier_ouvert"], ""),
        ("Les fichiers mis à la corbeille", ["corbeille"], ""),
        # Dans le doute, on cherche partout.
        ("Où apparaît 203.0.113.24 ?", [], "203.0.113.24"),
        ("Je cherche facture.pdf", [], "facture.pdf"),
        ("Quand le compte invite a-t-il été créé ?", ["compte_windows"], ""),
    ],
)
def test_traduire(question, types, recherche):
    assert traduire(question) == {
        "types": types, "recherche": recherche, "debut": None, "fin": None,
    }  # fmt: skip


def test_types_connus():
    assert {t for t, _ in INDICES} <= set(TypeConstat.__args__)


def poser(client, question="Fichiers effacés le 12 mars 2026", affaire=AFFAIRE, **options):
    return client.post(
        "/api/question", json={"affaire_id": str(affaire), "question": question}, **options
    )


def test_question(client):
    r = poser(client)
    assert r.status_code == 200, r.text
    assert r.json() == {
        "types": ["changement_fichier"], "recherche": "",
        "debut": "2026-03-12T00:00", "fin": "2026-03-13T00:00",
    }  # fmt: skip
    assert poser(client, headers={"Authorization": "Bearer autre"}).status_code == 404
    assert poser(client, "x" * 301).status_code == poser(client, "a\0bc").status_code == 422


def test_recherche(client, suivi, analyse, repondre):
    def chercher(**filtres):
        r = client.get("/api/recherche", params={"affaire": str(AFFAIRE)} | filtres)
        assert r.status_code == 200, r.text
        return r.json()

    assert chercher()["total"] == 0
    repondre(
        constat(nom="b"), constat("connexion", nom="a") | {"date": "2025-03-06T10:00:00+00:00"},
        constat("systeme", nom="sans date") | {"date": None},
    )  # fmt: skip
    suivi.avancer()
    # Un constat sans date se trouve aussi, à la fin.
    assert [c["donnees"]["nom"] for c in chercher()["constats"]] == ["a", "b", "sans date"]
    assert chercher(type=["systeme", "connexion"])["total"] == 2
    assert chercher(recherche="SANS")["total"] == 1
    assert chercher(debut="2025-03-06T12:00:00Z")["total"] == 1
    r = client.get("/api/recherche", params={"affaire": str(AFFAIRE), "type": "invente"})
    assert r.status_code == 422
    r = client.get(
        "/api/recherche", params={"affaire": str(AFFAIRE)}, headers={"Authorization": "Bearer x"}
    )
    assert r.status_code == 404
