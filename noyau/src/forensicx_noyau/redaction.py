"""Une phrase en français pour chaque constat, sans IA : elle ne dit que ce que l'outil a lu.

L'analyste la reprend ou la corrige avant de l'ajouter au rapport."""

from collections.abc import Callable
from datetime import UTC, datetime

LONGUEUR_MAX = 300
GRAVITES = {"critical": "critique", "high": "élevée", "medium": "moyenne", "low": "faible"}


def quand(date: datetime | None) -> str:
    return f"le {date.astimezone(UTC):%d/%m/%Y à %H:%M:%S} UTC" if date else ""


def _iso(valeur: str | None) -> str:
    try:
        return quand(datetime.fromisoformat(valeur or ""))
    except ValueError:
        return ""


def _court(valeur: object) -> str:
    """Sur une ligne, et sans noyer la phrase : le constat garde la valeur entière."""
    brut = " ".join(str(valeur).split())
    return brut if len(brut) <= LONGUEUR_MAX else brut[:LONGUEUR_MAX] + "…"


def _cite(valeur: object) -> str:
    return f"« {_court(valeur)} »"


def _bout(hote: object, port: object) -> str:
    texte = str(hote)
    if port in (None, ""):
        return texte
    return f"[{texte}]:{port}" if ":" in texte else f"{texte}:{port}"


def _trajet(d: dict) -> str:
    if not d.get("origine"):
        return ""
    return (
        f", de {_bout(d['origine'], d.get('port_origine'))}"
        f" vers {_bout(d.get('destination'), d.get('port_destination'))}"
    )


def _octets(n: object) -> str:
    return f"{n} octet{'s' if isinstance(n, int) and n > 1 else ''}"


def _alerte(d: dict, _: str) -> str:
    ou = _trajet(d) or f", sur {d.get('ordinateur')}, événement {d.get('evenement')}"
    return (
        f"une règle de détection a signalé {_cite(d.get('regle'))}, de gravité"
        f" {GRAVITES.get(d.get('gravite'), d.get('gravite'))}{ou}. C'est un indice à vérifier"
    )


def _evenement(d: dict, type_date: str) -> str:
    fait = f"l'ordinateur {d.get('ordinateur')} a noté l'événement {d.get('evenement')}"
    if type_date == "ecriture":
        fait = f"l'ordinateur {d.get('ordinateur')} a écrit l'événement {d.get('evenement')}"
    suite = f" : {_cite(d['resume'])}" if d.get("resume") else ""
    valeurs = f", avec les valeurs {_cite(d['valeurs'])}" if d.get("valeurs") else ""
    return f"{fait} de {_cite(d.get('source'))}{suite}{valeurs}"


def _processus(d: dict, _: str) -> str:
    fait = f"le processus {_cite(d.get('nom'))} (PID {d.get('pid')}) a démarré"
    if d.get("ligne_de_commande"):
        fait += f" avec la commande {_cite(d['ligne_de_commande'])}"
    return fait + (f". Il s'est arrêté {_iso(d['fin'])}" if _iso(d.get("fin")) else "")


def _connexion(d: dict, _: str) -> str:
    # La mémoire ne dit pas qui a ouvert la connexion.
    etat = f", dans l'état {d['etat']}" if d.get("etat") else ""
    processus = ""
    if d.get("processus"):
        processus = f", tenue par {_cite(d['processus'])} (PID {d['pid']})"
    return (
        f"la mémoire contient une connexion {d.get('protocole')} entre l'adresse locale"
        f" {_bout(d.get('adresse_locale'), d.get('port_local'))} et l'adresse distante"
        f" {_bout(d.get('adresse_distante'), d.get('port_distant'))}{etat}{processus}"
    )


def _zone(d: dict, _: str) -> str:
    suite = " Elle commence comme un programme Windows." if d.get("programme") else ""
    return (
        f"le processus {_cite(d.get('processus'))} (PID {d.get('pid')}) contient, à l'adresse"
        f" {d.get('adresse')}, une zone de mémoire à la fois modifiable et exécutable.{suite}"
    ).removesuffix(".")


def _fichier(d: dict, type_date: str) -> str:
    nature = "dossier" if d.get("nature") == "dossier" else "fichier"
    fait = f"le {nature} {'effacé ' if d.get('efface') else ''}{_cite(d.get('chemin'))}"
    if d.get("octets") is not None and nature == "fichier":
        fait += f" ({_octets(d['octets'])})"
    if type_date in ("creation", "modification"):
        fait += " a été créé" if type_date == "creation" else " a été modifié"
    else:
        fait += " a laissé une trace" if d.get("efface") else " est présent"
    if d.get("heure_locale"):
        fait += ", à l'heure de l'ordinateur, au fuseau inconnu"
    return fait + (f". Son empreinte SHA-256 est {d['sha256']}" if d.get("sha256") else "")


def _changement(d: dict, type_date: str) -> str:
    dossier = f" dans {_cite(d['dossier'])}" if d.get("dossier") else ", dans un dossier disparu"
    nature = "dossier" if d.get("nature") == "dossier" else "fichier"
    if type_date == "renommage":
        return (
            f"Windows a noté que le {nature} {_cite(d.get('ancien_nom'))} a été renommé"
            f" {_cite(d.get('nom'))}{dossier}"
        )
    verbe = "effacé" if type_date == "effacement" else "créé"
    return f"Windows a noté que le {nature} {_cite(d.get('nom'))} a été {verbe}{dossier}"


def _tache(d: dict, _: str) -> str:
    arguments = f" {d['arguments']}" if d.get("arguments") else ""
    quoi = f", déclenchée {_cite(d['declencheurs'])}" if d.get("declencheurs") else ""
    etat = "" if d.get("active") else ". Elle est désactivée"
    return (
        f"la tâche planifiée {_cite(d.get('nom'))} a été créée. Elle lance"
        f" {_cite(str(d.get('commande')) + arguments)}{quoi}{etat}"
    )


def _du_compte(d: dict) -> str:
    return f" de {d['utilisateur']}" if d.get("utilisateur") else ""


def _retrouve(d: dict) -> str:
    """D'où vient ce qui n'était plus visible."""
    notes = []
    if d.get("recupere"):
        notes.append("Cet élément était effacé, il a été retrouvé dans une zone libre")
    if d.get("efface"):
        notes.append("Le fichier qui le porte était effacé")
    if date := _iso(d.get("cliche_du")):
        notes.append(f"Il vient d'une copie gardée par Windows {date}")
    return "".join(f". {n}" for n in notes)


def _visite(d: dict, _: str) -> str:
    titre = f", intitulée {_cite(d['titre'])}" if d.get("titre") else ""
    return (
        f"l'historique{_du_compte(d)} ({d.get('navigateur')}) contient l'adresse"
        f" {_cite(d.get('adresse'))}{titre}{_retrouve(d)}"
    )


def _telechargement(d: dict, _: str) -> str:
    fin = "" if d.get("complet") is not False else ". Le téléchargement n'est pas complet"
    return (
        f"l'historique{_du_compte(d)} ({d.get('navigateur')}) contient le téléchargement"
        f" de {_cite(d.get('adresse'))} vers {_cite(d.get('cible'))}{fin}{_retrouve(d)}"
    )


def _execution(d: dict, type_date: str) -> str:
    programme, trace = _cite(d.get("programme")), d.get("preuve")
    if type_date == "execution":
        qui = f" par {d['utilisateur']}" if d.get("utilisateur") else ""
        fois = f", {d['nombre']} fois en tout" if d.get("nombre") else ""
        # Prefetch garde les huit derniers lancements : celui-ci n'est pas toujours le dernier.
        dernier = "" if trace == "Prefetch" else " pour la dernière fois"
        return f"d'après {trace}, {programme} a été lancé{qui}{dernier}{fois}"
    if type_date == "modification":
        return (
            f"d'après {trace}, Windows a connu le programme {programme}, modifié à cette date."
            " Cette trace ne prouve pas qu'il a été lancé"
        )
    return (
        f"d'après {trace}, Windows a noté le programme {programme} à son inventaire. Cette trace"
        " ne prouve pas qu'il a été lancé"
    )


def _demarrage(d: dict, _: str) -> str:
    qui = f" de {d['utilisateur']}" if d.get("utilisateur") else ""
    return (
        f"le registre{qui} contient le démarrage automatique {_cite(d.get('nom'))}, qui lance"
        f" {_cite(d.get('commande'))}. Sa clé a été modifiée à cette date"
    )


def _service(d: dict, _: str) -> str:
    compte = f" avec le compte {d['compte']}" if d.get("compte") else ""
    return (
        f"le service {_cite(d.get('nom'))} est inscrit au registre. Il lance"
        f" {_cite(d.get('commande') or d.get('bibliotheque'))}{compte}, démarrage"
        f" {d.get('demarrage')}. Sa clé a été modifiée à cette date"
    )


def _compte(d: dict, _: str) -> str:
    admin = " Il est administrateur." if d.get("administrateur") else ""
    inactif = " Il est désactivé." if d.get("desactive") else ""
    dernier = _iso(d.get("derniere_connexion"))
    connexion = f" Sa dernière connexion a eu lieu {dernier}." if dernier else ""
    return (
        f"le compte Windows {_cite(d.get('nom'))} a été créé ou renommé.{admin}{inactif}{connexion}"
    ).removesuffix(".")


def _usb(d: dict, _: str) -> str:
    numero = f", numéro {d['numero_de_serie']}," if d.get("numero_fiable") else ""
    return f"le périphérique USB {_cite(d.get('nom'))}{numero} a été branché"


def _saisie(d: dict, _: str) -> str:
    return (
        f"le registre de {d.get('utilisateur')} contient la saisie {_cite(d.get('valeur'))}"
        f" ({d.get('genre')})"
    )


def _reglage(d: dict, _: str) -> str:
    return f"le registre donne pour {_cite(d.get('nom'))} la valeur {_cite(d.get('valeur'))}"


def _web(d: dict, _: str) -> str:
    if not d.get("methode"):
        return f"un échange web sans requête lisible a eu lieu{_trajet(d)}"
    recu = f", {_octets(d['octets_recus'])} reçus" if d.get("octets_recus") else ""
    genre = f" de type {d['contenu_recu']}" if recu and d.get("contenu_recu") else ""
    # L'hôte est déclaré par le client : l'adresse jointe est celle du trajet.
    return (
        f"une requête {d['methode']} a demandé"
        f" {_cite(str(d.get('hote') or '') + str(d.get('adresse') or ''))}{_trajet(d)}"
        f" (réponse {d.get('statut') or 'absente'}{recu}{genre})"
    )


def _requete(d: dict, _: str) -> str:
    methode = f" par la méthode {d['methode']}" if d.get("methode") else ""
    octets = f", {_octets(d['octets'])}" if d.get("octets") is not None else ""
    indices = f". Indices relevés, à vérifier : {_court(d['indices'])}" if d.get("indices") else ""
    return (
        f"l'adresse {d.get('origine')} a demandé {_cite(d.get('adresse'))} au serveur web{methode}"
        f" (réponse {d.get('statut')}{octets}){indices}"
    )


def _visiteur(d: dict, _: str) -> str:
    indices = f". Indices relevés, à vérifier : {_court(d['indices'])}" if d.get("indices") else ""
    return (
        f"l'adresse {d.get('adresse')} a envoyé {d.get('requetes')} requête(s) au serveur web,"
        f" dont {d.get('refusees')} refusée(s),"
        f" du {_iso(d.get('premiere')).removeprefix('le ')} au"
        f" {_iso(d.get('derniere')).removeprefix('le ')}{indices}"
    )


def _nom(d: dict, _: str) -> str:
    reponses = f". Réponse : {_court(d['reponses'])}" if d.get("reponses") else ""
    return f"l'adresse {d.get('origine')} a demandé le nom {_cite(d.get('nom'))}{reponses}"


def _tls(d: dict, _: str) -> str:
    nom = f" pour le serveur {_cite(d['serveur'])}" if d.get("serveur") else ""
    if not d.get("etablie"):
        return f"une session chiffrée a été tentée{nom}{_trajet(d)}, sans aboutir"
    return f"une session chiffrée a été établie{nom}{_trajet(d)}"


def _certificat(d: dict, _: str) -> str:
    return (
        f"la capture contient un certificat au nom de {_cite(d.get('sujet'))}, émis par"
        f" {_cite(d.get('emetteur'))}"
    )


def _fichier_reseau(d: dict, _: str) -> str:
    origine, destination = d.get("origine"), d.get("destination")
    de, vers = (origine, destination) if d.get("envoye_par_origine") else (destination, origine)
    nom = f" {_cite(d['nom'])}" if d.get("nom") else ""
    empreinte = f". Son empreinte SHA-256 est {d['sha256']}" if d.get("sha256") else ""
    return (
        f"un fichier{nom} de type {d.get('genre') or 'inconnu'} ({_octets(d.get('octets'))}) est"
        f" passé de {de} à {vers}{empreinte}"
    )


def _echange(d: dict, _: str) -> str:
    return f"la capture contient un échange {d.get('journal')}{_trajet(d)} : {_cite(d['details'])}"


def _flux(d: dict, _: str) -> str:
    return (
        f"une connexion {d.get('protocole')} a commencé{_trajet(d)} :"
        f" {_octets(d.get('octets_envoyes') or 0)} dans ce sens,"
        f" {_octets(d.get('octets_recus') or 0)} en retour"
    )


def _machine(d: dict, _: str) -> str:
    nom = f" s'appelle {_cite(d['nom'])}" if d.get("nom") else " est active"
    comptes = f". Comptes vus : {_court(d['comptes'])}" if d.get("comptes") else ""
    return f"la machine {d.get('adresse')}{nom}{comptes}"


def _adresse(d: dict, _: str) -> str:
    noms = f" ({_court(d['noms'])})" if d.get("noms") else ""
    return (
        f"l'adresse d'Internet {d.get('adresse')}{noms} a échangé avec"
        f" {_court(d.get('machines'))} : {d.get('connexions')} connexion(s),"
        f" ports {_court(d.get('ports'))},"
        f" {_octets(d.get('octets_envoyes') or 0)} sortis du réseau et"
        f" {_octets(d.get('octets_recus') or 0)} entrés,"
        f" du {_iso(d.get('premiere')).removeprefix('le ')} au"
        f" {_iso(d.get('derniere')).removeprefix('le ')}"
    )


def _partition(d: dict, type_date: str | None) -> str:
    nom = _cite(d.get("nom") or d.get("description"))
    fait = f"{d.get('systeme') or 'de système inconnu'}, {_octets(d.get('octets'))}"
    if type_date != "formatage":
        return f"le disque contient la partition {nom}, {fait}"
    local = ", à l'heure de l'ordinateur, au fuseau inconnu," if d.get("heure_locale") else ""
    avant = d.get("effaces_avant_formatage")
    return (
        f"la partition {nom}, {fait}, porte cette date{local} comme date de formatage"
        + (f". Les {avant} fichiers créés avant sont tous effacés" if avant else "")
    )  # fmt: skip


def _journal(d: dict, _: str) -> str:
    return f"le disque contient le journal {_cite(d.get('chemin'))}, empreinte {d.get('sha256')}"


def _examine(d: dict, _: str) -> str:
    return (
        f"le fichier {_cite(d.get('fichier'))}, examiné sans être lancé, est de type"
        f" {d.get('genre')} ({_octets(d.get('octets'))}). Son empreinte SHA-256 est"
        f" {d.get('sha256')}"
    )


def _regle(d: dict, _: str) -> str:
    sens = f" : {_court(d['description'])}" if d.get("description") else ""
    auteur = f" (auteur : {_court(d['auteur'])})" if d.get("auteur") else ""
    return (
        f"le fichier {_cite(d.get('fichier'))} correspond à la règle YARA"
        f" {_cite(d.get('regle'))}{auteur}{sens}. C'est un indice à vérifier"
    )


def _capacite(d: dict, _: str) -> str:
    techniques = f" ({_court(d['techniques'])})" if d.get("techniques") else ""
    return (
        f"le code du fichier {_cite(d.get('fichier'))}, étudié sans être lancé, contient la"
        f" capacité {_cite(d.get('nom'))}{techniques}. Rien ne dit qu'elle a servi"
    )


def _texte_programme(d: dict, _: str) -> str:
    return (
        f"le fichier {_cite(d.get('fichier'))} contient le texte {_cite(d.get('texte'))}"
        f" ({d.get('nature')})"
    )


def _extrait(d: dict, _: str) -> str:
    etat = " effacé" if d.get("efface") else ""
    return (
        f"le fichier{etat} {_cite(d.get('chemin'))} a été extrait, sans être lancé. Le contenu"
        f" extrait a pour empreinte SHA-256 {d.get('sha256')}"
    )


def _document_extrait(d: dict, _: str) -> str:
    etat = " effacé" if d.get("efface") else ""
    return (
        f"le fichier{etat} {_cite(d.get('chemin'))} ({_octets(d.get('octets'))}) a été sorti de"
        f" l'image pour être lu. Son empreinte SHA-256 est {d.get('sha256')}"
    )


def _installe(d: dict, _: str) -> str:
    nom = " ".join(str(x) for x in (d.get("nom"), d.get("version")) if x)
    editeur = f", de {_cite(d['editeur'])}," if d.get("editeur") else ""
    return f"le registre inscrit le programme {_cite(nom)}{editeur} parmi les programmes installés"


def _ouvert(d: dict, type_date: str) -> str:
    quoi = _cite(d.get("cible"))
    support = f", sur {d['support']}" if d.get("support") else ""
    volume = f" nommé {_cite(d['volume'])}" if support and d.get("volume") else ""
    trace = f" ({d['source']})" if d.get("source") else ""
    fait = f"le compte {d['utilisateur']}" if d.get("utilisateur") else "un utilisateur"
    if type_date == "ouverture":
        return f"{fait} a ouvert {quoi}{support}{volume}{trace}{_retrouve(d)}"
    return f"Windows garde une trace de {quoi}{support}{volume}{trace}{_retrouve(d)}"


def _courriel(d: dict, type_date: str) -> str:
    verbe = "a été reçu" if type_date == "reception" else "a été envoyé"
    sujet = f"intitulé {_cite(d['sujet'])}" if d.get("sujet") else "sans objet"
    de = f" de {_cite(d['de'])}" if d.get("de") else ""
    a = f" à {_cite(d['a'])}" if d.get("a") else ""
    pieces = str(d.get("pieces") or "").splitlines()
    joint = f", avec {len(pieces)} pièce(s) jointe(s) : {_court(', '.join(pieces))}"
    return f"un courriel {sujet} {verbe}{de}{a}{joint if pieces else ''}{_retrouve(d)}"


DATES_DE_DOCUMENT = {"creation": " a été créé", "modification": " a été enregistré",
                     "impression": " a été imprimé"}  # fmt: skip


def _document(d: dict, type_date: str) -> str:
    qui = d.get("modifie_par") if type_date == "modification" else d.get("auteur")
    par = f" par {_cite(qui)}" if qui else ""
    fait = DATES_DE_DOCUMENT.get(type_date)
    fait = f"{fait}{par}, d'après ses propres données" if fait else " est présent"
    local = ", à l'heure de l'appareil, au fuseau inconnu" if d.get("heure_locale") else ""
    titre = f", intitulé {_cite(d['titre'])}," if d.get("titre") else ""
    joint = f". Il était joint au courriel {_cite(d.get('courriel_sujet'))}"
    return (
        f"le fichier {'effacé ' if d.get('efface') else ''}{_cite(d.get('fichier'))}"
        f" ({d.get('contenu')}){titre}{fait}{local}"
        f"{'. ' + str(d['remarque']).removesuffix('.') if d.get('remarque') else ''}"
        f"{joint if d.get('courriel_sujet') else ''}"
        f". Son empreinte SHA-256 est {d.get('sha256')}"
    )


def _message(d: dict, _: str) -> str:
    sens = "envoyé à" if d.get("sens") == "envoyé" else "reçu de"
    texte = f" : {_cite(d['texte'])}" if d.get("texte") else ""
    return (
        f"un message {d.get('application')} a été {sens} {_cite(d.get('correspondant'))}{texte}"
        f"{_retrouve(d)}"
    )


def _appel(d: dict, _: str) -> str:
    nom = f" ({_court(d['nom'])})" if d.get("nom") else ""
    duree = f", d'une durée de {d['duree_s']} secondes" if d.get("duree_s") else ""
    return (
        f"un appel {d.get('sens')} ({d.get('application')}) avec {_cite(d.get('correspondant'))}"
        f"{nom} a eu lieu{duree}{_retrouve(d)}"
    )


def _contact(d: dict, _: str) -> str:
    coordonnees = ", ".join(str(d.get("coordonnees") or "").splitlines())
    suite = f" : {_court(coordonnees)}" if coordonnees else ""
    return (
        f"le carnet {_cite(d.get('application'))} contient le contact {_cite(d.get('nom'))}"
        f"{suite}{_retrouve(d)}"
    )


def _en_ligne(d: dict, type_date: str) -> str:
    compte = f", avec le compte {d['compte']}" if d.get("compte") else ""
    nom = f" pour {_cite(d['nom'])}" if d.get("nom") else ""
    ajout = ", ajouté à cette date" if type_date == "ajout" else ""
    return f"{d.get('service')} a noté : {d.get('action')}{nom}{ajout}{compte}{_retrouve(d)}"


def _corbeille(d: dict, _: str) -> str:
    return (
        f"le fichier {_cite(d.get('chemin_origine'))} ({_octets(d.get('octets'))}) a été mis à la"
        f" corbeille{_retrouve(d)}"
    )


def _indexe(d: dict, _: str) -> str:
    return (
        f"l'index de recherche de Windows contient {_cite(d.get('chemin'))}, modifié à cette date."
        " Il peut garder la trace d'un fichier disparu"
    )


PHRASES: dict[str, Callable[[dict, str], str]] = {
    "alerte": _alerte, "evenement": _evenement, "processus": _processus, "connexion": _connexion,
    "zone_executable": _zone, "fichier_disque": _fichier, "modification_fichier": _fichier,
    "changement_fichier": _changement, "tache_planifiee": _tache, "visite_web": _visite,
    "telechargement_web": _telechargement, "execution_programme": _execution,
    "demarrage_automatique": _demarrage, "service_windows": _service, "compte_windows": _compte,
    "peripherique_usb": _usb, "saisie_windows": _saisie, "reglage_windows": _reglage,
    "echange_web": _web, "nom_demande": _nom, "session_tls": _tls, "certificat": _certificat,
    "fichier": _fichier_reseau, "echange": _echange, "flux": _flux, "machine": _machine,
    "adresse_externe": _adresse, "partition": _partition, "journal_windows": _journal,
    "journal_web": _journal, "requete_web": _requete, "visiteur_web": _visiteur,
    "programme_examine": _examine, "regle_yara": _regle, "capacite": _capacite,
    "texte_programme": _texte_programme, "fichier_extrait": _extrait,
    "document_extrait": _document_extrait, "programme_installe": _installe,
    "fichier_ouvert": _ouvert, "courriel": _courriel, "document": _document, "message": _message,
    "appel": _appel, "contact": _contact, "fichier_en_ligne": _en_ligne, "corbeille": _corbeille,
    "fichier_indexe": _indexe,
}  # fmt: skip


def decrire(constat: dict, preuve: str) -> str:
    """« Sur « disque.E01 », le 19/09/2020 à 02:24:06 UTC, … ». Vide pour un type sans phrase."""
    ecrire = PHRASES.get(constat["type"])
    if ecrire is None:
        return ""
    debut = ", ".join(x for x in (f"dans {_cite(preuve)}", quand(constat["date"])) if x)
    return f"{debut[0].upper()}{debut[1:]}, {ecrire(constat['donnees'], constat['type_date'])}."
