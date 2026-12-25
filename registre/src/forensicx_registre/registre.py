"""Registre des preuves : seul module qui relie la base, le journal et le coffre."""

import hashlib
import os
import re
from dataclasses import dataclass, fields
from datetime import UTC, date, datetime
from pathlib import Path
from typing import BinaryIO
from uuid import UUID, uuid4

import psycopg
from psycopg.rows import dict_row

from . import journal
from .coffre import Coffre
from .erreurs import ErreurIntegrite, ErreurRegistre
from .journal import Anomalie

# Champs de la fiche recopiés dans le journal, pour repérer une fiche modifiée dans la base.
_CHAMPS_ATTESTES = (
    "nom", "nature", "sha256", "taille", "remettant", "lieu", "recue_le", "methode", "motif",
    "autorisation", "conserver_jusqu_au", "emplacement",
)  # fmt: skip
AVANCE_MAX = 50 * 366 * 86_400


@dataclass(frozen=True)
class Reception:
    """Renseignements obligatoires à la réception d'une preuve."""

    nom: str
    nature: str
    remettant: str
    lieu: str
    recue_le: datetime
    methode: str
    motif: str
    autorisation: str
    conserver_jusqu_au: date

    def __post_init__(self):
        for champ in fields(self):
            valeur = getattr(self, champ.name)
            if isinstance(valeur, str) and not valeur.strip():
                raise ErreurRegistre(f"Champ obligatoire : {champ.name}")
        if self.nom in (".", "..") or re.search(r"[/\\\x00-\x1f]", self.nom):
            raise ErreurRegistre("Le nom de la preuve ne doit contenir ni chemin ni contrôle.")
        if len(self.nom.encode()) > 255:
            raise ErreurRegistre("Le nom de la preuve dépasse 255 octets.")
        if self.recue_le.tzinfo is None:
            raise ErreurRegistre("La date de réception doit préciser son fuseau horaire.")
        if self.recue_le > datetime.now(UTC):
            raise ErreurRegistre("La date de réception est dans le futur.")


def _attestation(fiche: dict) -> dict[str, str | int]:
    def texte(valeur):
        if isinstance(valeur, datetime):
            return valeur.astimezone(UTC).isoformat(timespec="microseconds")
        return valeur.isoformat() if isinstance(valeur, date) else valeur

    return {champ: texte(fiche[champ]) for champ in _CHAMPS_ATTESTES}


def lire_empreinte(saisie: str) -> str:
    empreinte = saisie.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", empreinte):
        raise ErreurRegistre("L'empreinte fournie n'est pas un SHA-256.")
    return empreinte


PREFIXE_ESSAI = "ESSAI-"


class Registre:
    def __init__(self, conn: psycopg.Connection, coffre: Coffre):
        self._conn = conn
        self._coffre = coffre

    def ouvrir_affaire(
        self, *, reference: str, intitule: str, responsable: str, acteur: str,
        essai: bool = False,
    ) -> UUID:  # fmt: skip
        """`essai` ne se choisit qu'ici : une affaire réelle ne devient jamais un essai."""
        if not (reference.strip() and intitule.strip() and responsable.strip()):
            raise ErreurRegistre("Référence, intitulé et responsable sont obligatoires.")
        # La référence se lit partout, des listes aux rapports : elle dit toujours la vérité.
        if essai and not reference.startswith(PREFIXE_ESSAI):
            raise ErreurRegistre(
                f"La référence d'une affaire d'essai commence par « {PREFIXE_ESSAI} »."
            )
        if not essai and reference.upper().startswith(PREFIXE_ESSAI):
            raise ErreurRegistre(
                f"« {PREFIXE_ESSAI} » est réservé aux affaires d'essai. Changez la référence, ou"
                " déclarez un essai."
            )
        identifiant = uuid4()
        try:
            with self._conn.transaction():
                proche = self._conn.execute(
                    "SELECT reference FROM registre.affaire WHERE lower(reference) = lower(%s)",
                    (reference,),
                ).fetchone()
                if proche:
                    raise ErreurRegistre(f"L'affaire {proche[0]} existe déjà.")
                self._conn.execute(
                    "INSERT INTO registre.affaire (id, reference, intitule, responsable, creee_le)"
                    " VALUES (%s,%s,%s,%s,%s)",
                    (identifiant, reference, intitule, responsable, datetime.now(UTC)),
                )
                journal.ajouter(
                    self._conn, acteur=acteur, action="affaire_ouverte", motif=intitule,
                    affaire_id=identifiant,
                    details={"reference": reference, "responsable": responsable}
                    | ({"essai": True} if essai else {}),
                )  # fmt: skip
        except psycopg.errors.UniqueViolation:
            raise ErreurRegistre(f"L'affaire {reference} existe déjà.") from None
        return identifiant

    def cloturer_affaire(self, affaire_id: UUID, *, acteur: str, motif: str) -> None:
        with self._conn.transaction():
            self._affaire_ouverte(affaire_id)
            restantes = self._conn.execute(
                "SELECT count(*) FROM registre.copie_travail c JOIN registre.preuve p"
                " ON p.id = c.preuve_id WHERE p.affaire_id = %s AND c.detruite_le IS NULL",
                (affaire_id,),
            ).fetchone()[0]
            if restantes:
                raise ErreurRegistre(f"{restantes} copie(s) de travail à détruire avant clôture.")
            self._conn.execute(
                "UPDATE registre.affaire SET statut = 'cloturee' WHERE id = %s", (affaire_id,)
            )
            journal.ajouter(
                self._conn, acteur=acteur, action="affaire_cloturee", motif=motif,
                affaire_id=affaire_id,
            )  # fmt: skip

    def inscrire_export(self, affaire_id: UUID, *, acteur: str, motif: str, sha256: str) -> None:
        """L'empreinte de l'archive permet de prouver plus tard qu'elle n'a pas changé."""
        with self._conn.transaction():
            journal.ajouter(
                self._conn, acteur=acteur, action="affaire_exportee", motif=motif,
                affaire_id=affaire_id, details={"sha256": sha256},
            )  # fmt: skip

    def donner_avis(
        self, affaire_id: UUID, *, acteur: str, motif: str, confirme: bool, genre: str,
        valeur: str, sha256: str,
    ) -> None:  # fmt: skip
        """Avis d'un analyste sur un lien entre preuves. Le dernier compte, tous restent lisibles.

        L'empreinte dit sur quel état du lien il porte."""
        with self._conn.transaction():
            self._affaire_ouverte(affaire_id)
            journal.ajouter(
                self._conn, acteur=acteur, motif=motif, affaire_id=affaire_id,
                action="lien_confirme" if confirme else "lien_rejete",
                details={"genre": genre, "valeur": valeur, "sha256": sha256},
            )  # fmt: skip

    def ajouter_phrase(
        self, affaire_id: UUID, phrase_id: UUID, *, acteur: str, texte: str, nature: str,
        constats: list[dict], sha256: str, envoi_id: str | None = None,
    ) -> None:  # fmt: skip
        """Une phrase du rapport, avec les constats qu'elle cite et leur empreinte.

        Elle ne se modifie pas : elle se retire, et les deux restent au journal."""
        with self._conn.transaction():
            self._affaire_ouverte(affaire_id)
            for analyse in {c["analyse_id"] for c in constats}:
                demande = self._analyse(analyse, "analyse_demandee")
                if demande is None or demande[0] != affaire_id:
                    raise ErreurRegistre("Un constat cité n'est pas dans cette affaire.")
            journal.ajouter(
                self._conn, acteur=acteur, action="phrase_ajoutee", motif=texte,
                affaire_id=affaire_id,
                details={
                    "phrase_id": str(phrase_id), "nature": nature,
                    # Le journal n'accepte pas de liste : « analyse/numéro », séparés par un blanc.
                    "constats": " ".join(f"{c['analyse_id']}/{c['numero']}" for c in constats),
                    "sha256": sha256,
                } | ({"envoi_id": envoi_id} if envoi_id else {}),
            )  # fmt: skip

    def _est_essai(self, affaire_id: UUID) -> bool:
        """Dit par l'ouverture, au journal, donc sans retour possible."""
        return bool(self._conn.execute(
            "SELECT 1 FROM registre.entree_journal WHERE affaire_id = %s"
            " AND action = 'affaire_ouverte' AND details->>'essai' = 'true'",
            (affaire_id,),
        ).fetchone())  # fmt: skip

    def _assistant_autorise(self, affaire_id: UUID) -> bool:
        derniere = self._conn.execute(
            "SELECT action FROM registre.entree_journal WHERE affaire_id = %s"
            " AND action IN ('assistant_autorise', 'assistant_retire')"
            " ORDER BY sequence DESC LIMIT 1",
            (affaire_id,),
        ).fetchone()
        return derniere is not None and derniere[0] == "assistant_autorise"

    def decider_assistant(
        self, affaire_id: UUID, *, acteur: str, motif: str, autorise: bool
    ) -> None:
        with self._conn.transaction():
            journal.verrouiller(self._conn)
            self._affaire_ouverte(affaire_id)
            if autorise and not self._est_essai(affaire_id):
                raise ErreurRegistre("L'IA est réservée aux affaires ouvertes comme essais.")
            if self._assistant_autorise(affaire_id) == autorise:
                raise ErreurRegistre("L'assistant est déjà dans cet état pour cette affaire.")
            journal.ajouter(
                self._conn, acteur=acteur, motif=motif, affaire_id=affaire_id,
                action="assistant_autorise" if autorise else "assistant_retire",
            )  # fmt: skip

    def inscrire_envoi(
        self, affaire_id: UUID, *, acteur: str, envoi_id: str, sha256: str, modele: str,
        constats: int,
    ) -> None:  # fmt: skip
        """Une personne envoie des constats à une IA extérieure. L'empreinte est celle du texte."""
        with self._conn.transaction():
            journal.verrouiller(self._conn)
            self._affaire_ouverte(affaire_id)
            if not (self._est_essai(affaire_id) and self._assistant_autorise(affaire_id)):
                raise ErreurRegistre("L'assistant n'est pas autorisé pour cette affaire.")
            journal.ajouter(
                self._conn, acteur=acteur, action="assistant_envoi", affaire_id=affaire_id,
                motif=f"Résumé demandé à {modele}",
                details={
                    "envoi_id": envoi_id, "sha256": sha256, "modele": modele, "constats": constats,
                },
            )  # fmt: skip

    def retirer_phrase(self, affaire_id: UUID, phrase_id: UUID, *, acteur: str, motif: str) -> None:
        with self._conn.transaction():
            journal.verrouiller(self._conn)
            self._affaire_ouverte(affaire_id)
            actions = [
                a
                for (a,) in self._conn.execute(
                    "SELECT action FROM registre.entree_journal WHERE affaire_id = %s"
                    " AND action IN ('phrase_ajoutee', 'phrase_retiree')"
                    " AND details->>'phrase_id' = %s",
                    (affaire_id, str(phrase_id)),
                )
            ]
            if actions != ["phrase_ajoutee"]:
                raise ErreurRegistre("Cette phrase n'est plus dans le rapport.")
            journal.ajouter(
                self._conn, acteur=acteur, action="phrase_retiree", motif=motif,
                affaire_id=affaire_id, details={"phrase_id": str(phrase_id)},
            )  # fmt: skip

    def valider_rapport(self, affaire_id: UUID, *, acteur: str, motif: str, sha256: str) -> None:
        with self._conn.transaction():
            self._affaire_ouverte(affaire_id)
            journal.ajouter(
                self._conn, acteur=acteur, action="rapport_valide", motif=motif,
                affaire_id=affaire_id, details={"sha256": sha256},
            )  # fmt: skip

    def deposer(
        self,
        affaire_id: UUID,
        source: BinaryIO,
        reception: Reception,
        *,
        acteur: str,
        sha256_attendu: str | None = None,
        taille: int | None = None,
        lien: dict[str, str] | None = None,
    ) -> UUID:
        """Dépose un original. En cas d'erreur, aucune fiche de preuve n'est créée.

        `lien` relie au journal une preuve extraite à sa preuve d'origine."""
        if sha256_attendu is not None:
            sha256_attendu = lire_empreinte(sha256_attendu)
        if not acteur.strip():
            raise ErreurRegistre("L'acteur est obligatoire.")
        with self._conn.transaction():
            self._affaire_ouverte(affaire_id)

        identifiant = uuid4()
        empreinte = self._coffre.preparer(identifiant, source, taille)
        try:
            self._controler_depot(affaire_id, empreinte, reception, acteur, sha256_attendu, taille)
        except BaseException:
            self._coffre.abandonner(identifiant)
            raise

        # Si l'inscription échoue ensuite, l'original reste au coffre et le contrôle le signale.
        # Le supprimer serait risqué : une coupure peut masquer une inscription réussie.
        emplacement = self._coffre.confirmer(identifiant)
        fiche = {
            **vars(reception), "id": identifiant, "affaire_id": affaire_id,
            "sha256": empreinte.sha256, "taille": empreinte.taille, "emplacement": emplacement,
            "deposee_le": datetime.now(UTC),
        }  # fmt: skip
        with self._conn.transaction():
            self._affaire_ouverte(affaire_id)
            self._conn.execute(
                "INSERT INTO registre.preuve (id, affaire_id, nom, nature, sha256, taille,"
                " remettant, lieu, recue_le, methode, motif, autorisation, conserver_jusqu_au,"
                " emplacement, deposee_le) VALUES (%(id)s, %(affaire_id)s, %(nom)s, %(nature)s,"
                " %(sha256)s, %(taille)s, %(remettant)s, %(lieu)s, %(recue_le)s, %(methode)s,"
                " %(motif)s, %(autorisation)s, %(conserver_jusqu_au)s, %(emplacement)s,"
                " %(deposee_le)s)",
                fiche,
            )
            journal.ajouter(
                self._conn, acteur=acteur, action="preuve_deposee", motif=reception.motif,
                affaire_id=affaire_id, preuve_id=identifiant,
                details=_attestation(fiche) | {"empreinte_fournie": sha256_attendu} | (lien or {}),
            )  # fmt: skip
        return identifiant

    def deposer_extrait(
        self,
        analyse_id: UUID,
        source: BinaryIO,
        *,
        nature: str,
        remettant: str,
        acteur: str,
        motif: str,
        sha256: str,
        taille: int,
        prefixe: str = "extrait",
    ) -> UUID:
        """Dépose des fichiers qu'une analyse a sortis d'une preuve, avec le lien vers celle-ci."""
        fin = self._analyse(analyse_id, "analyse_finie")
        if fin is None or not fin[2]["sha256_manifeste"]:
            raise ErreurRegistre("Cette analyse n'a pas de résultat inscrit au journal.")
        _, origine_id, details = fin
        origine = self._preuve(origine_id)
        # La place du préfixe et de l'extension, dans la limite de 255 octets.
        base = Path(origine["nom"]).stem.encode()[:200].decode(errors="ignore")
        reception = Reception(
            nom=f"{prefixe}-{base}.zip",
            nature=nature,
            remettant=remettant,
            lieu="FORENSIC-X",
            recue_le=datetime.now(UTC),
            methode=f"Extraction par {details['outil']} {details['version']}",
            motif=motif,
            autorisation=origine["autorisation"],
            conserver_jusqu_au=origine["conserver_jusqu_au"],
        )
        lien = {
            "origine_id": str(origine_id), "origine_sha256": origine["sha256"],
            "analyse_id": str(analyse_id),
        }  # fmt: skip
        return self.deposer(
            origine["affaire_id"], source, reception, acteur=acteur, sha256_attendu=sha256,
            taille=taille, lien=lien,
        )  # fmt: skip

    def declarer_avance(self, preuve_id: UUID, avance_s: int, *, acteur: str, motif: str) -> None:
        """Inscrit l'écart entre l'horloge de la machine et l'heure exacte, en secondes.

        La preuve et ses dates ne changent pas. La dernière déclaration compte ; zéro l'annule."""
        if abs(avance_s) > AVANCE_MAX:
            raise ErreurRegistre("Le décalage dépasse cinquante ans.")
        fiche = self._preuve(preuve_id)
        with self._conn.transaction():
            self._affaire_ouverte(fiche["affaire_id"])
            suite = self._suite_du_depot(fiche["affaire_id"])[preuve_id]
            if suite["origine_id"]:
                raise ErreurRegistre("Déclarez ce décalage sur la preuve d'origine.")
            if suite["avance_s"] == avance_s:
                raise ErreurRegistre("Ce décalage est déjà déclaré.")
            journal.ajouter(
                self._conn, acteur=acteur, action="horloge_declaree", motif=motif,
                affaire_id=fiche["affaire_id"], preuve_id=preuve_id,
                details={"avance_s": avance_s, "avance_precedente_s": suite["avance_s"]},
            )  # fmt: skip

    def _suite_du_depot(self, affaire_id: UUID) -> dict[UUID, dict]:
        """Origine et horloge de chaque preuve, lues dans le journal, qui seul fait foi."""
        suites: dict[UUID, dict] = {}
        for preuve_id, action, details in self._conn.execute(
            "SELECT preuve_id, action, details FROM registre.entree_journal WHERE affaire_id = %s"
            " AND action IN ('preuve_deposee', 'horloge_declaree') ORDER BY sequence",
            (affaire_id,),
        ):
            suite = suites.setdefault(preuve_id, {"origine_id": None, "avance_s": 0})
            if action == "preuve_deposee":
                suite["origine_id"] = details.get("origine_id")
            else:
                suite["avance_s"] = details["avance_s"]
        # Une preuve extraite porte les dates de la même machine que sa preuve d'origine.
        for suite in suites.values():
            if origine := suite["origine_id"] and suites.get(UUID(suite["origine_id"])):
                suite["avance_s"] = origine["avance_s"]
        return suites

    def verifier_preuve(self, preuve_id: UUID, *, acteur: str) -> None:
        """Relit l'original en entier et inscrit le résultat au journal."""
        fiche = self._preuve(preuve_id)
        try:
            self._relire(fiche)
        except ErreurIntegrite as e:
            self._incident(fiche, acteur, str(e))
            raise
        journal.ajouter(
            self._conn, acteur=acteur, action="preuve_verifiee", motif="Contrôle d'intégrité",
            affaire_id=fiche["affaire_id"], preuve_id=preuve_id,
            details={"sha256": fiche["sha256"]},
        )  # fmt: skip

    def creer_copie(self, preuve_id: UUID, dossier: Path, *, acteur: str, motif: str) -> UUID:
        """Délivre une copie de travail vérifiée, en lecture seule."""
        fiche = self._preuve(preuve_id)
        with self._conn.transaction():
            self._affaire_ouverte(fiche["affaire_id"])
        identifiant = uuid4()
        repertoire = dossier / str(identifiant)
        repertoire.mkdir(mode=0o750, parents=True)
        chemin = repertoire / fiche["nom"]
        try:
            with chemin.open("xb") as sortie:
                self._relire(fiche, sortie)
                sortie.flush()
                os.fsync(sortie.fileno())
            chemin.chmod(0o440)
            with self._conn.transaction():
                self._affaire_ouverte(fiche["affaire_id"])
                self._conn.execute(
                    "INSERT INTO registre.copie_travail VALUES (%s,%s,%s,%s,%s,NULL)",
                    (identifiant, preuve_id, fiche["sha256"], str(chemin), datetime.now(UTC)),
                )
                journal.ajouter(
                    self._conn, acteur=acteur, action="copie_creee", motif=motif,
                    affaire_id=fiche["affaire_id"], preuve_id=preuve_id,
                    details={"copie_id": str(identifiant), "sha256": fiche["sha256"]},
                )  # fmt: skip
        except BaseException as e:
            chemin.unlink(missing_ok=True)
            repertoire.rmdir()
            if isinstance(e, ErreurIntegrite):
                self._incident(fiche, acteur, str(e))
            raise
        return identifiant

    def detruire_copie(self, copie_id: UUID, *, acteur: str, motif: str) -> None:
        with self._conn.transaction():
            ligne = self._conn.execute(
                "SELECT c.emplacement, c.detruite_le, p.id, p.affaire_id"
                " FROM registre.copie_travail c JOIN registre.preuve p ON p.id = c.preuve_id"
                " WHERE c.id = %s FOR UPDATE OF c",
                (copie_id,),
            ).fetchone()
            if ligne is None:
                raise ErreurRegistre("Copie de travail inconnue.")
            emplacement, detruite_le, preuve_id, affaire_id = ligne
            if detruite_le:
                raise ErreurRegistre("Cette copie de travail est déjà détruite.")
            chemin = Path(emplacement)
            # L'emplacement vient de la base : il ne doit pas pouvoir désigner un autre fichier.
            if chemin.parent.name != str(copie_id):
                raise ErreurIntegrite("L'emplacement de cette copie a été modifié dans la base.")
            absente = not chemin.exists()
            chemin.unlink(missing_ok=True)
            if chemin.parent.exists():
                chemin.parent.rmdir()
            self._conn.execute(
                "UPDATE registre.copie_travail SET detruite_le = %s WHERE id = %s",
                (datetime.now(UTC), copie_id),
            )
            journal.ajouter(
                self._conn, acteur=acteur, action="copie_detruite", motif=motif,
                affaire_id=affaire_id, preuve_id=preuve_id,
                details={"copie_id": str(copie_id), "fichier_deja_absent": absente},
            )  # fmt: skip

    def demander_analyse(
        self, copie_id: UUID, analyse_id: UUID, *, outil: str, acteur: str, motif: str,
        objet: str | None = None,
    ) -> dict:  # fmt: skip
        """Inscrit la demande et désigne la copie à analyser. Le registre ne lance rien."""
        with self._conn.transaction():
            ligne = self._conn.execute(
                "SELECT c.emplacement, c.sha256, p.id, p.affaire_id, p.nom"
                " FROM registre.copie_travail c JOIN registre.preuve p ON p.id = c.preuve_id"
                " WHERE c.id = %s AND c.detruite_le IS NULL FOR SHARE OF c",
                (copie_id,),
            ).fetchone()
            if ligne is None:
                raise ErreurRegistre("Cette copie de travail n'existe plus.")
            emplacement, sha256, preuve_id, affaire_id, nom = ligne
            self._affaire_ouverte(affaire_id)
            if self._analyse(analyse_id, "analyse_demandee"):
                raise ErreurRegistre("Cette analyse est déjà inscrite.")
            journal.ajouter(
                self._conn, acteur=acteur, action="analyse_demandee", motif=motif,
                affaire_id=affaire_id, preuve_id=preuve_id,
                details={
                    "analyse_id": str(analyse_id), "copie_id": str(copie_id), "outil": outil,
                    "sha256": sha256,
                } | ({"objet": objet} if objet else {}),
            )  # fmt: skip
        return {
            "affaire_id": affaire_id, "preuve_id": preuve_id, "nom": nom, "sha256": sha256,
            "fichier": f"{copie_id}/{Path(emplacement).name}",
        }  # fmt: skip

    def affaire_d_analyse(self, analyse_id: UUID) -> UUID | None:
        demande = self._analyse(analyse_id, "analyse_demandee")
        return demande and demande[0]

    def annuler_analyse(self, analyse_id: UUID, *, acteur: str, motif: str) -> None:
        """Inscrit la demande d'annulation ; la fin suit. Une répétition est sans effet."""
        with self._conn.transaction():
            journal.verrouiller(self._conn)
            demande = self._analyse(analyse_id, "analyse_demandee")
            if demande is None:
                raise ErreurRegistre("Aucune demande inscrite pour cette analyse.")
            if self._analyse(analyse_id, "analyse_finie"):
                raise ErreurRegistre("Cette analyse est déjà finie.")
            if self._analyse(analyse_id, "annulation_demandee"):
                return
            affaire_id, preuve_id, details = demande
            journal.ajouter(
                self._conn, acteur=acteur, action="annulation_demandee", motif=motif,
                affaire_id=affaire_id, preuve_id=preuve_id,
                details={"analyse_id": str(analyse_id), "outil": details["outil"]},
            )  # fmt: skip

    def conclure_analyse(
        self, analyse_id: UUID, *, acteur: str, etat: str, version: str, sha256: str | None
    ) -> None:
        """Inscrit la fin et l'empreinte du manifeste. Une répétition est sans effet."""
        with self._conn.transaction():
            journal.verrouiller(self._conn)
            demande = self._analyse(analyse_id, "analyse_demandee")
            if demande is None:
                raise ErreurRegistre("Aucune demande inscrite pour cette analyse.")
            if self._analyse(analyse_id, "analyse_finie"):
                return
            affaire_id, preuve_id, details = demande
            journal.ajouter(
                self._conn, acteur=acteur, action="analyse_finie", motif="Fin de l'analyse",
                affaire_id=affaire_id, preuve_id=preuve_id,
                details={
                    "analyse_id": str(analyse_id), "outil": details["outil"], "version": version,
                    "etat": etat, "sha256_manifeste": sha256,
                },
            )  # fmt: skip

    def _analyse(self, analyse_id: UUID, action: str) -> tuple | None:
        return self._conn.execute(
            "SELECT affaire_id, preuve_id, details FROM registre.entree_journal"
            " WHERE action = %s AND details->>'analyse_id' = %s",
            (action, str(analyse_id)),
        ).fetchone()

    def controler(self, *, relire_originaux: bool = False) -> list[Anomalie]:
        """Compare le journal, les fiches et le coffre, sans rien modifier."""
        # Une seule vue de la base : un dépôt simultané ne doit pas passer pour une anomalie.
        with self._conn.transaction():
            self._conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            anomalies = journal.verifier(self._conn)
            attestees = {
                e.preuve_id: e.details
                for e in journal.parcourir(self._conn)
                if e.action == "preuve_deposee"
            }
            with self._conn.cursor(row_factory=dict_row) as curseur:
                fiches = {f["id"]: f for f in curseur.execute("SELECT * FROM registre.preuve")}
        presents = self._coffre.identifiants()

        for identifiant in attestees.keys() - fiches.keys():
            anomalies.append(Anomalie("fiche_absente", f"Fiche supprimée : {identifiant}"))
        for identifiant, fiche in fiches.items():
            details = attestees.get(identifiant)
            if details is None:
                anomalies.append(Anomalie("fiche_sans_depot", f"Sans dépôt : {identifiant}"))
                continue
            for champ, valeur in _attestation(fiche).items():
                if details.get(champ) != valeur:
                    anomalies.append(
                        Anomalie("fiche_modifiee", f"Champ {champ} modifié : {identifiant}")
                    )
        for identifiant in (attestees.keys() | fiches.keys()) - presents:
            anomalies.append(Anomalie("original_absent", f"Original absent : {identifiant}"))
        recentes = {ligne[0] for ligne in self._conn.execute("SELECT id FROM registre.preuve")}
        for identifiant in presents - (attestees.keys() | fiches.keys() | recentes):
            anomalies.append(Anomalie("original_orphelin", f"Original sans fiche : {identifiant}"))
        if relire_originaux:
            for identifiant in fiches.keys() & presents:
                try:
                    self._relire(fiches[identifiant])
                except ErreurIntegrite as e:
                    anomalies.append(Anomalie("original_altere", str(e)))
        return anomalies

    def historique(self, affaire_id: UUID) -> list[dict]:
        """Export de conservation d'une affaire, sans le contenu des preuves."""
        return [
            {
                "sequence": e.sequence, "date_utc": e.date_utc.astimezone(UTC).isoformat(),
                "acteur": e.acteur, "action": e.action, "motif": e.motif,
                "preuve_id": str(e.preuve_id) if e.preuve_id else None, "details": e.details,
                "empreinte_precedente": e.empreinte_precedente, "empreinte": e.empreinte,
            }
            for e in journal.parcourir(self._conn)
            if e.affaire_id == affaire_id
        ]  # fmt: skip

    def lister_affaires(self, sujet: str | None) -> list[dict]:
        """Affaires d'une personne, ou toutes si aucun sujet n'est donné."""
        with self._conn.cursor(row_factory=dict_row) as curseur:
            return curseur.execute(
                "SELECT a.*, (SELECT count(*) FROM registre.preuve p WHERE p.affaire_id = a.id)"
                " AS preuves FROM registre.affaire a WHERE %(sujet)s::text IS NULL OR EXISTS"
                " (SELECT FROM registre.affaire_membre m WHERE m.affaire_id = a.id"
                " AND m.sujet = %(sujet)s) ORDER BY a.creee_le DESC",
                {"sujet": sujet},
            ).fetchall()

    def activite(self, sujet: str | None) -> dict:
        """Les dernières preuves et les derniers gestes des affaires d'une personne."""
        siennes = (
            "(%(sujet)s::text IS NULL OR EXISTS (SELECT FROM registre.affaire_membre m"
            " WHERE m.affaire_id = x.affaire_id AND m.sujet = %(sujet)s))"
        )
        with self._conn.cursor(row_factory=dict_row) as curseur:
            preuves = curseur.execute(
                "SELECT id, affaire_id, nom, nature, sha256, taille, deposee_le"  # noqa: S608
                f" FROM registre.preuve x WHERE {siennes} ORDER BY deposee_le DESC LIMIT 500",
                {"sujet": sujet},
            ).fetchall()
            gestes = curseur.execute(
                "SELECT sequence, affaire_id, preuve_id, acteur, action, date_utc"  # noqa: S608
                " FROM registre.entree_journal x WHERE affaire_id IS NOT NULL"
                f" AND {siennes} ORDER BY sequence DESC LIMIT 30",
                {"sujet": sujet},
            ).fetchall()
        return {"preuves": preuves, "gestes": gestes}

    def lire_affaire(self, affaire_id: UUID) -> dict | None:
        """Fiche d'une affaire, avec ses preuves et ses copies de travail."""
        with self._conn.cursor(row_factory=dict_row) as curseur:
            affaire = curseur.execute(
                "SELECT * FROM registre.affaire WHERE id = %s", (affaire_id,)
            ).fetchone()
            if affaire is None:
                return None
            preuves = curseur.execute(
                "SELECT * FROM registre.preuve WHERE affaire_id = %s ORDER BY deposee_le",
                (affaire_id,),
            ).fetchall()
            copies = curseur.execute(
                "SELECT c.* FROM registre.copie_travail c JOIN registre.preuve p"
                " ON p.id = c.preuve_id WHERE p.affaire_id = %s ORDER BY c.creee_le",
                (affaire_id,),
            ).fetchall()
        suites = self._suite_du_depot(affaire_id)
        absente = {"origine_id": None, "avance_s": 0}
        preuves = [p | suites.get(p["id"], absente) for p in preuves]
        return affaire | {
            "essai": self._est_essai(affaire_id), "preuves": preuves, "copies": copies,
        }  # fmt: skip

    def affaire_de_preuve(self, preuve_id: UUID) -> UUID | None:
        ligne = self._conn.execute(
            "SELECT affaire_id FROM registre.preuve WHERE id = %s", (preuve_id,)
        ).fetchone()
        return ligne[0] if ligne else None

    def affaire_de_copie(self, copie_id: UUID) -> UUID | None:
        ligne = self._conn.execute(
            "SELECT p.affaire_id FROM registre.copie_travail c JOIN registre.preuve p"
            " ON p.id = c.preuve_id WHERE c.id = %s",
            (copie_id,),
        ).fetchone()
        return ligne[0] if ligne else None

    def _controler_depot(self, affaire_id, empreinte, reception, acteur, attendu, taille) -> None:
        if empreinte.taille == 0:
            raise ErreurRegistre("Le fichier est vide : la collecte a probablement échoué.")
        if taille is not None and empreinte.taille != taille:
            raise ErreurIntegrite(
                f"{empreinte.taille} octets lus sur {taille} : la source a changé ou est tronquée."
            )
        if attendu is not None and attendu != empreinte.sha256:
            journal.ajouter(
                self._conn, acteur=acteur, action="incident_empreinte", motif=reception.motif,
                affaire_id=affaire_id,
                details={
                    "nom": reception.nom, "remettant": reception.remettant,
                    "sha256_attendu": attendu, "sha256_calcule": empreinte.sha256,
                },
            )  # fmt: skip
            raise ErreurIntegrite(
                "L'empreinte calculée diffère de celle fournie. Incident inscrit, dépôt refusé."
            )
        double = self._conn.execute(
            "SELECT nom FROM registre.preuve WHERE affaire_id = %s AND sha256 = %s",
            (affaire_id, empreinte.sha256),
        ).fetchone()
        if double:
            raise ErreurRegistre(f"Contenu déjà déposé dans cette affaire : preuve {double[0]}")

    def _relire(self, fiche: dict, sortie: BinaryIO | None = None) -> None:
        calcul = hashlib.sha256()
        for bloc in self._coffre.lire(fiche["id"]):
            calcul.update(bloc)
            if sortie:
                sortie.write(bloc)
        if calcul.hexdigest() != fiche["sha256"]:
            raise ErreurIntegrite(f"L'original {fiche['id']} ne correspond plus à sa fiche.")

    def _incident(self, fiche: dict, acteur: str, message: str) -> None:
        journal.ajouter(
            self._conn, acteur=acteur, action="incident_integrite", motif=message,
            affaire_id=fiche["affaire_id"], preuve_id=fiche["id"],
        )  # fmt: skip

    def _preuve(self, preuve_id: UUID) -> dict:
        with self._conn.cursor(row_factory=dict_row) as curseur:
            fiche = curseur.execute(
                "SELECT * FROM registre.preuve WHERE id = %s", (preuve_id,)
            ).fetchone()
        if fiche is None:
            raise ErreurRegistre("Preuve inconnue.")
        return fiche

    def _affaire_ouverte(self, affaire_id: UUID) -> None:
        ligne = self._conn.execute(
            "SELECT statut FROM registre.affaire WHERE id = %s FOR UPDATE", (affaire_id,)
        ).fetchone()
        if ligne is None:
            raise ErreurRegistre("Affaire inconnue.")
        if ligne[0] != "ouverte":
            raise ErreurRegistre("Cette affaire est clôturée.")
