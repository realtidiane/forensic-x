import json

import httpx2
import pytest
from conftest import AFFAIRE, COPIE, constat

from forensicx_noyau.question import TYPES, Assistant, dates, mots, traduire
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


def test_mots():
    assert mots("Où est « facture mars.docm » ?", "facture") == "facture mars.docm"
    assert mots("Qui a contacté 203.0.113.24 ?", "") == "203.0.113.24"
    assert mots("Alertes Emotet", "Emotet") == "Emotet"
    # Un mot ordinaire, ou absent de la question, ne filtre rien.
    assert mots("Les fichiers effacés", "fichiers") == ""
    assert mots("Les fichiers effacés", "Emotet") == ""


def test_types_connus():
    assert set(TYPES) <= set(TypeConstat.__args__)


def modele(contenu=None, code=200):
    """Un faux Ollama, et ce qu'il a reçu."""
    recus = []

    def repondre(requete):
        recus.append((requete.url.path, json.loads(requete.content)))
        if contenu is None:
            raise httpx2.ReadTimeout("trop long")
        return httpx2.Response(code, json={"message": {"content": contenu}})

    client = httpx2.Client(transport=httpx2.MockTransport(repondre), base_url="http://assistant")
    return Assistant(client, "essai"), recus


def test_un_modele_qui_repond_mal_ne_choisit_rien():
    for contenu, code in ((None, 200), ("pas du json", 200), ("[]", 200), ('{"types": 3}', 200),
                          ('{"types": [], "nom": ""}', 500)):  # fmt: skip
        assert modele(contenu, code)[0].choisir("question ?") is None
    choix = modele('{"types": ["alerte", "invente"], "nom": "Emotet"}')[0].choisir("Alertes Emotet")
    assert traduire("Alertes Emotet", choix) == {
        "types": ["alerte"], "recherche": "Emotet", "debut": None, "fin": None,
    }  # fmt: skip


def poser(client, question="Fichiers effacés le 12 mars 2026", affaire=AFFAIRE, **options):
    return client.post(
        "/api/question", json={"affaire_id": str(affaire), "question": question}, **options
    )


def test_question(client, contexte, suivi, analyse, repondre):
    r = poser(client)
    assert r.status_code == 200, r.text
    assert r.json() == {
        "types": [], "recherche": "", "debut": "2026-03-12T00:00", "fin": "2026-03-13T00:00",
        "assistant": "absent",
    }  # fmt: skip
    assert poser(client, headers={"Authorization": "Bearer autre"}).status_code == 404
    assert poser(client, "x" * 301).status_code == poser(client, "a\0bc").status_code == 422

    # Une analyse en cours a besoin de la mémoire : le modèle n'est pas appelé.
    assistant, recus = modele('{"types": ["changement_fichier"], "nom": ""}')
    object.__setattr__(contexte, "assistant", assistant)
    assert poser(client).json()["assistant"] == "analyse" and not recus
    repondre(constat())
    suivi.avancer()
    r = poser(client).json()
    assert (r["types"], r["assistant"]) == (["changement_fichier"], "utilise")
    # Le modèle ne reçoit que la consigne et la question.
    ((chemin, corps),) = recus
    assert chemin == "/api/chat" and len(corps["messages"]) == 2
    assert corps["messages"][1]["content"] == "Fichiers effacés le 12 mars 2026"
    with assistant._verrou:
        assert poser(client).json()["assistant"] == "occupe"
    # Une analyse demandée rend d'abord la mémoire du modèle.
    client.post(
        "/api/analyses", json={"copie_id": str(COPIE), "outil": "volatility", "motif": "suite"}
    )
    assert recus[-1] == ("/api/generate", {"model": "essai", "keep_alive": 0})


def test_un_assistant_en_panne_n_empeche_rien(client, contexte):
    object.__setattr__(contexte, "assistant", modele()[0])
    assert poser(client).json()["assistant"] == "muet"
    corps = {"copie_id": str(COPIE), "outil": "volatility", "motif": "suite"}
    assert client.post("/api/analyses", json=corps).status_code == 201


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
