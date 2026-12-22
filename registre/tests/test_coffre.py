import hashlib
import io
from uuid import uuid4

import pytest

from forensicx_registre.coffre import BLOC, ETIQUETTE, TAILLE_ENTETE, CoffreFichiers
from forensicx_registre.erreurs import ErreurIntegrite, ErreurRegistre


def ranger(coffre, contenu):
    identifiant = uuid4()
    empreinte = coffre.preparer(identifiant, io.BytesIO(contenu), len(contenu))
    coffre.confirmer(identifiant)
    return identifiant, empreinte


@pytest.mark.parametrize("taille", [1, BLOC - 1, BLOC, BLOC + 1, 3 * BLOC])
def test_aller_retour(coffre, taille):
    contenu = (bytes(range(256)) * (taille // 256 + 1))[:taille]
    identifiant, empreinte = ranger(coffre, contenu)
    assert b"".join(coffre.lire(identifiant)) == contenu
    assert (empreinte.sha256, empreinte.taille) == (hashlib.sha256(contenu).hexdigest(), taille)


def test_lectures_partielles_de_la_source(coffre):
    class SourceLente(io.BytesIO):
        def read(self, taille=-1):
            return super().read(min(taille, 1000))

    contenu = b"abc" * 500_000
    identifiant = uuid4()
    coffre.preparer(identifiant, SourceLente(contenu), None)
    coffre.confirmer(identifiant)
    assert b"".join(coffre.lire(identifiant)) == contenu


def test_original_chiffre_et_en_lecture_seule(coffre, racine):
    identifiant, _ = ranger(coffre, b"texte reconnaissable")
    fichier = racine / "originaux" / f"{identifiant}.fxc"
    assert b"reconnaissable" not in fichier.read_bytes()
    assert fichier.stat().st_mode & 0o777 == 0o400


BLOC_CHIFFRE = BLOC + ETIQUETTE


@pytest.mark.parametrize(
    "alterer",
    [
        lambda d: d[:-1] + bytes([d[-1] ^ 1]),
        lambda d: d[:20] + bytes([d[20] ^ 1]) + d[21:],
        lambda d: d[: TAILLE_ENTETE + 2 * BLOC_CHIFFRE],
        lambda d: d + b"ajout",
        lambda d: (
            d[:TAILLE_ENTETE]
            + d[TAILLE_ENTETE + BLOC_CHIFFRE : TAILLE_ENTETE + 2 * BLOC_CHIFFRE]
            + d[TAILLE_ENTETE : TAILLE_ENTETE + BLOC_CHIFFRE]
            + d[TAILLE_ENTETE + 2 * BLOC_CHIFFRE :]
        ),
        lambda d: b"",
    ],
    ids=["dernier-octet", "en-tete", "bloc-final-retire", "ajout", "blocs-inverses", "vide"],
)
def test_alteration_refusee(coffre, racine, alterer):
    identifiant, _ = ranger(coffre, b"x" * (2 * BLOC + 10))
    fichier = racine / "originaux" / f"{identifiant}.fxc"
    fichier.chmod(0o600)
    fichier.write_bytes(alterer(fichier.read_bytes()))
    with pytest.raises(ErreurIntegrite):
        list(coffre.lire(identifiant))


def test_originaux_echanges(coffre, racine):
    a, _ = ranger(coffre, b"a")
    b, _ = ranger(coffre, b"b")
    (racine / "originaux" / f"{a}.fxc").replace(racine / "originaux" / f"{b}.fxc")
    with pytest.raises(ErreurIntegrite):
        list(coffre.lire(b))


def test_mauvaise_cle(coffre, racine):
    identifiant, _ = ranger(coffre, b"a")
    with pytest.raises(ErreurIntegrite):
        list(CoffreFichiers(racine, b"\0" * 32).lire(identifiant))


def test_original_jamais_ecrase(coffre):
    identifiant, _ = ranger(coffre, b"premier")
    coffre.preparer(identifiant, io.BytesIO(b"second"), None)
    with pytest.raises(FileExistsError):
        coffre.confirmer(identifiant)
    assert b"".join(coffre.lire(identifiant)) == b"premier"


def test_source_en_erreur_ne_laisse_rien(coffre, racine):
    class SourceEnPanne(io.BytesIO):
        def read(self, taille=-1):
            raise OSError("disque débranché")

    with pytest.raises(OSError):
        coffre.preparer(uuid4(), SourceEnPanne(), None)
    assert not list((racine / "en-attente").iterdir())


def test_espace_insuffisant(coffre):
    with pytest.raises(ErreurRegistre, match="Espace insuffisant"):
        coffre.preparer(uuid4(), io.BytesIO(b"a"), 1 << 60)


def test_support_debranche(tmp_path):
    with pytest.raises(ErreurRegistre, match="branché"):
        CoffreFichiers(tmp_path / "absent", b"\0" * 32)
