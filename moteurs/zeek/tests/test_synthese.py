import json

import pytest

from moteur_zeek.synthese import adresses_externes, lire_compte, machines


def reponse(compte, nom, mot=8):
    """Réponse SAMR de niveau 21, comme Windows l'envoie."""
    textes = [compte.encode("utf-16-le"), nom.encode("utf-16-le"), b""]
    corps = b"\0\0\2\0".ljust(mot, b"\0") + (21).to_bytes(mot, "little") + b"\1" * 48
    pointeur = b"\0\0\2\0".ljust(mot, b"\0")
    for t in textes:
        corps += (len(t).to_bytes(2, "little") * 2).ljust(mot, b"\0") + pointeur
    corps += bytes(200)
    for t in textes[:2]:
        n = (len(t) // 2).to_bytes(mot, "little")
        corps += n + bytes(mot) + n + t + bytes(-len(t) % mot)
    return corps.hex()


def ecrire(dossier, **journaux):
    for nom, lignes in journaux.items():
        (dossier / f"{nom}.log").write_text("".join(json.dumps(x) + "\n" for x in lignes))


def extremites(origine, destination="10.0.0.1", port=445):
    return {
        "ts": "2026-08-09T02:07:45Z", "id.orig_h": origine, "id.orig_p": 5000,
        "id.resp_h": destination, "id.resp_p": port, "proto": "tcp",
    }  # fmt: skip


@pytest.mark.parametrize("mot", [4, 8])
def test_nom_complet(mot):
    assert lire_compte(reponse("rvance", "Raymond Vance", mot)) == ("rvance", "Raymond Vance")


@pytest.mark.parametrize("faux", ["", "zz", "00" * 10, "15" * 300, reponse("a", "Bob")[:-20]])
def test_reponse_sans_nom(faux):
    assert lire_compte(faux) in (None, ("a", "Bo"))  # Une réponse coupée ne fait rien planter.


def test_machine_reunie(tmp_path):
    a = extremites("10.0.0.5")
    ecrire(
        tmp_path,
        dhcp=[{"assigned_addr": "10.0.0.5", "mac": "00:12:f0:28:d4:34", "host_name": "PC-1",
               "domain": "exemple.test"}],
        kerberos=[a | {"client": "PC-1$/EXEMPLE.TEST", "success": True},
                  a | {"client": "rvance/EXEMPLE", "success": True},
                  a | {"client": "admin/EXEMPLE", "success": False}],
        ntlm=[extremites("10.0.0.9") | {"username": "admin", "hostname": "KALI", "success": False}],
        comptes=[a | {"reponse": reponse("rvance", "Raymond Vance")}],
    )  # fmt: skip
    (machine,) = machines(tmp_path)
    assert machine["donnees"] == {
        "adresse": "10.0.0.5", "nom": "PC-1", "mac": "00:12:f0:28:d4:34",
        "domaine": "exemple.test, exemple", "comptes": "rvance",
        "personnes": "Raymond Vance (rvance)",
    }  # fmt: skip
    assert {"fichier": "bruts/comptes.log", "ligne": 0} in machine["sources"]


def test_protocole_sur_un_port_inhabituel(tmp_path):
    """Un nom ne suffit pas à écarter une adresse : NetSupport parle HTTP sur le port 443."""

    def flux(destination, port, service, duree=1.5):
        return extremites("10.0.0.5", destination, port) | {"service": service, "duration": duree}

    ecrire(
        tmp_path,
        conn=[flux("8.8.8.8", 443, "ssl"), flux("93.152.1.1", 443, "http", 7337.5)],
        dns=[extremites("10.0.0.5") | {"query": n, "answers": [a]}
             for n, a in (("a.test", "8.8.8.8"), ("b.test", "93.152.1.1"))],
    )  # fmt: skip
    pirate, banal = (c["donnees"] for c in adresses_externes(tmp_path))
    assert (pirate["adresse"], pirate["noms"]) == ("93.152.1.1", "b.test")
    assert (pirate["inhabituel"], pirate["duree_max_s"]) == ("HTTP sur le port 443", 7337.5)
    assert banal["inhabituel"] is None


def test_adresses_sans_nom_en_tete(tmp_path):
    def flux(destination, port, recus, origine="10.0.0.5"):
        return extremites(origine, destination, port) | {"orig_bytes": 10, "resp_bytes": recus}

    ecrire(
        tmp_path,
        conn=[flux("8.8.8.8", 443, 9_000_000), flux("45.1.2.3", 2917, 50), flux("45.1.2.3", 80, 5),
              flux("10.0.0.7", 445, 1), flux("10.0.0.5", 3389, 7, origine="194.61.24.102")],
        dns=[extremites("10.0.0.5") | {"query": "dns.exemple.test", "answers": ["8.8.8.8"]}],
        http=[extremites("10.0.0.5", "45.1.2.3", 80) | {"host": "45.1.2.3"}],
    )  # fmt: skip
    constats = [c["donnees"] for c in adresses_externes(tmp_path)]
    assert [c["adresse"] for c in constats] == ["45.1.2.3", "194.61.24.102", "8.8.8.8"]
    assert constats[0]["noms"] is None and constats[0]["ports"] == "2917/tcp, 80/tcp"
    assert constats[0]["octets_recus"] == 55 and constats[0]["connexions"] == 2
    entrant = constats[1]
    assert (entrant["sens"], entrant["machines"]) == ("entrant", "10.0.0.5")
    assert (entrant["octets_envoyes"], entrant["octets_recus"]) == (7, 10)
    assert constats[2]["noms"] == "dns.exemple.test"
