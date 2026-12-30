"""Relève dans un constat ce qui peut se retrouver dans une autre preuve.

Rien n'est deviné : une valeur est relevée telle que l'outil l'a écrite, à la casse près. Les textes
viennent de preuves hostiles : chaque expression régulière est bornée.
"""

import hashlib
import re
from collections.abc import Iterator
from ipaddress import IPv4Address, IPv6Address, ip_address
from urllib.parse import unquote, urlsplit

# À augmenter quand la lecture change : les analyses déjà faites sont alors relues.
VERSION = 2
VALEUR_MAX = 300

# Un point d'appui est un fait qui rend un élément digne d'attention, jamais une preuve.
ALERTE = "alerte"
INTERNET = "internet"
TELECHARGEMENT = "telechargement"
INJECTION = "injection"
DOSSIER = "dossier_inhabituel"
DEMARRAGE = "demarrage"
EFFACE = "efface"
IDENTIFIEE = "identifiee"
# Une de ses requêtes à un serveur web ressemble à une attaque.
ATTAQUE_WEB = "attaque_web"
# Le fichier a été confié au moteur des programmes, ou l'un de ses textes cite cette valeur.
EXAMINE = "examine"
# Ce texte était caché : le programme le déchiffre ou le construit.
TEXTE_CACHE = "texte_cache"
# Le document d'une personne, pas un fichier livré avec Windows ou avec un programme.
DOCUMENT = "document"
# Le nom annonce un genre de fichier, le contenu en est un autre.
DEGUISE = "deguise"
# Joint à un courriel, ou rangé dans un stockage en ligne.
TRANSMIS = "transmis"
# L'inverse d'un point d'appui : la capture montre le nom demandé avant de joindre cette adresse.
NOMMEE = "nommee"

PROGRAMMES = "exe|dll|sys|scr|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|msi|jar|lnk|py"
ARCHIVES = "zip|7z|rar|cab|iso|img|gz"
NOM = re.compile(rf"[^\\/:*?\"<>|\r\n]{{1,200}}\.(?:{PROGRAMMES}|{ARCHIVES})", re.IGNORECASE)
CHEMIN = re.compile(
    r"(?:\\\\[\w.$-]{1,64}|\\\?\?\\[A-Za-z]:|[A-Za-z]:|%\w{1,40}%|\\SystemRoot"
    r"|\\Device\\HarddiskVolume\d{1,3})"
    rf"(?:\\[^\\/:*?\"<>|\r\n]{{1,200}}){{1,30}}?\.(?:{PROGRAMMES}|{ARCHIVES})(?![\w.])",
    re.IGNORECASE,
)
ADRESSE_WEB = re.compile(r"https?://[^\s\"'<>)\\]{3,1000}", re.IGNORECASE)
HACHE = re.compile(r"\b(MD5|SHA1|SHA256)\s?[=:]\s?([0-9a-f]{32,64})(?![0-9a-f])", re.IGNORECASE)
LONGUEURS = {"md5": 32, "sha1": 40, "sha256": 64}
# Un fichier vide, ou une empreinte non calculée.
SANS_CONTENU = {hashlib.new(nom, usedforsecurity=False).hexdigest() for nom in LONGUEURS} | {
    "0" * n for n in LONGUEURS.values()
}
DOMAINE = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{1,62}")
CHAMP = re.compile(r"^([A-Za-z]\w{0,60}) : (.*)$", re.MULTILINE)
# Ceux que Windows crée lui-même se retrouvent partout et n'apprennent rien.
COMPTES_DE_WINDOWS = re.compile(
    r"-|system|système|local service|network service|service local|service réseau|anonymous logon"
    r"|dwm-\d+|umfd-\d+|n/a|s-1-[\d-]+|.*\$",
    re.IGNORECASE,
)
CHAMPS_DE_COMPTE = {"SubjectUserName", "TargetUserName", "User", "AccountName", "UserName"}
# Ils nomment un format dans un texte XML : personne ne les visite.
ESPACES_DE_NOMS = {"schemas.microsoft.com", "schemas.xmlsoap.org", "www.w3.org"}
INHABITUEL = re.compile(
    r"\\(users|documents and settings|programdata|temp|tmp|perflogs|\$recycle\.bin|recycler"
    r"|windows\\(temp|debug|tasks|fonts|media))\\",
    re.IGNORECASE,
)
# Les applications s'installent aussi dans le profil : ce dossier ne surprend pas.
HABITUEL = re.compile(r"\\appdata\\local\\(microsoft|programs|google|packages)\\", re.IGNORECASE)
# Types sans élément utile, ou qui répètent un autre constat.
SANS_ELEMENT = (
    "partition", "systeme", "certificat", "modification_fichier", "journal_windows",
    "peripherique_usb", "journal_web", "visiteur_web", "fichier_extrait",
    "regle_yara", "capacite", "programme_installe", "contact", "appel", "fichier_indexe",
)  # fmt: skip
# Ce qu'une personne écrit ou reçoit. Un texte, une icône ou une page web se retrouvent partout.
CONTENU_PERSONNEL = re.compile(
    r"document|classeur|présentation|texte (?:RTF|Open)|PDF|archive|bloc-notes|base Access|image"
)
EXTENSION_PERSONNELLE = re.compile(
    r"\.(?:docx?|docm|xlsx?|xlsm|xlsb|pptx?|pptm|od[tsp]|pdf|rtf|zip|7z|rar|jpe?g|png|tiff?|heic|one)$",
    re.IGNORECASE,
)
DU_SYSTEME = re.compile(
    r"^/(?:windows|program files|programdata|users/(?:public|default|all users))\b"
    r"|/appdata/|/cache/",
    re.IGNORECASE,
)
ADRESSE_DE_COURRIEL = re.compile(r"[\w.+-]{1,64}@[\w.-]{1,190}\.[a-z]{2,24}", re.IGNORECASE)
# Volatility ne lit que les quatorze premiers caractères du nom d'un processus.
NOM_COUPE = 14

type Element = tuple[str, str]


def lire_adresse(valeur: object) -> IPv4Address | IPv6Address | None:
    """L'adresse d'une machine précise, ou rien : ni boucle locale, ni diffusion."""
    try:
        adresse = ip_address(str(valeur or "").strip().split("%")[0])
    except ValueError:
        return None
    if isinstance(adresse, IPv6Address) and adresse.ipv4_mapped:
        adresse = adresse.ipv4_mapped
    if (
        adresse.is_loopback or adresse.is_multicast or adresse.is_unspecified
        or adresse.is_link_local or str(adresse).endswith(".255")
        or isinstance(adresse, IPv4Address) and adresse.packed[0] in (0, 255)
    ):  # fmt: skip
        return None
    return adresse


def _inhabituel(dossier: str) -> bool:
    return bool(INHABITUEL.search(dossier) and not HABITUEL.search(dossier))


class Releve:
    """Éléments d'un constat, chacun avec ses points d'appui."""

    def __init__(self) -> None:
        self.elements: dict[Element, set[str]] = {}

    def ajouter(self, genre: str, valeur: str, *appuis: str) -> None:
        if valeur and len(valeur) <= VALEUR_MAX:
            self.elements.setdefault((genre, valeur), set()).update(appuis)

    def appuyer(self, appui: str, *genres: str) -> None:
        """Ajoute un point d'appui aux éléments déjà relevés, de ces genres ou de tous."""
        for (genre, _), appuis in self.elements.items():
            if not genres or genre in genres:
                appuis.add(appui)

    def adresse(self, valeur: object) -> None:
        if adresse := lire_adresse(valeur):
            self.ajouter("adresse", str(adresse), *([INTERNET] if adresse.is_global else []))

    def hote(self, valeur: object) -> None:
        """Un nom de domaine ou une adresse, avec ou sans port."""
        texte = str(valeur or "").strip().lower().rstrip(".")
        if lire_adresse(texte.strip("[]")):
            self.adresse(texte.strip("[]"))
            return
        texte = texte.rsplit(":", 1)[0] if texte.count(":") == 1 else texte
        if lire_adresse(texte):
            self.adresse(texte)
        elif (
            DOMAINE.fullmatch(texte)
            and not texte.endswith(".arpa")
            and texte not in ESPACES_DE_NOMS
        ):
            self.ajouter("domaine", texte)

    def lien_web(self, valeur: object) -> None:
        try:
            morceaux = urlsplit(str(valeur or ""))
            self.hote(morceaux.netloc.rpartition("@")[2])
        except ValueError:
            return
        self.nom_de_fichier(unquote(morceaux.path).rpartition("/")[2])

    def nom_de_fichier(self, nom: object, dossier: str = "") -> None:
        """`dossier` finit par une barre oblique inverse."""
        nom = str(nom or "").strip()
        if NOM.fullmatch(nom):
            self.ajouter("programme", nom.lower(), *([DOSSIER] if _inhabituel(dossier) else []))

    def chemin(self, valeur: object) -> None:
        """Un chemin de Windows, seul ou au milieu d'une commande."""
        texte = str(valeur or "")
        for trouve in CHEMIN.finditer(texte[:20_000]):
            dossier, barre, nom = trouve.group().rpartition("\\")
            self.nom_de_fichier(nom, dossier + barre)
            if dossier.startswith("\\\\"):
                self.machine_ou_adresse(dossier[2:].partition("\\")[0])

    def commande(self, valeur: object) -> None:
        texte = str(valeur or "").strip()
        self.chemin(texte)
        # « coreupdater.exe -x » ne porte pas de chemin.
        self.nom_de_fichier(texte.strip('"').partition(" ")[0].rpartition("\\")[2])
        for trouve in ADRESSE_WEB.finditer(texte[:20_000]):
            self.lien_web(trouve.group())

    def machine_ou_adresse(self, valeur: object) -> None:
        if lire_adresse(valeur):
            self.adresse(valeur)
        else:
            self.machine(valeur)

    def machine(self, valeur: object) -> None:
        nom = str(valeur or "").strip().strip("\\").upper().partition(".")[0]
        if re.fullmatch(r"[A-Z0-9_-]{2,63}", nom) and not nom.isdigit():
            self.ajouter("machine", nom)

    def compte(self, valeur: object) -> None:
        nom = str(valeur or "").strip().rpartition("\\")[2].partition("@")[0].lower()
        if nom and not COMPTES_DE_WINDOWS.fullmatch(nom):
            self.ajouter("compte", nom)

    def empreinte(self, valeur: object) -> None:
        texte = str(valeur or "").strip().lower()
        for nom, longueur in LONGUEURS.items():
            if re.fullmatch(rf"[0-9a-f]{{{longueur}}}", texte) and texte not in SANS_CONTENU:
                self.ajouter("empreinte", f"{nom} {texte}")

    def processus(self, nom: object, commande: object = None) -> None:
        nom = str(nom or "").strip()
        premier = str(commande or "").strip().strip('"')
        self.chemin(commande)
        if len(nom) >= NOM_COUPE and not NOM.fullmatch(nom):
            entier = re.search(re.escape(nom) + r"[\w .-]{0,100}", premier, re.IGNORECASE)
            if entier and NOM.match(entier.group()):
                self.nom_de_fichier(NOM.match(entier.group()).group())
            else:
                self.ajouter("programme_coupe", nom.lower())
        else:
            self.nom_de_fichier(nom)

    def texte(self, valeur: object) -> None:
        """Les valeurs d'un événement, une par ligne. Une adresse n'est lue que seule sur sa ligne :
        « 6.1.7601.17 » au milieu d'un texte est un numéro de version."""
        for ligne in str(valeur or "")[:40_000].splitlines():
            ligne = ligne.strip()
            if 6 < len(ligne) < 46 and ("." in ligne or ":" in ligne):
                self.adresse(ligne)
            if "\\" in ligne or "http" in ligne:
                self.commande(ligne)
            for nom, hache in HACHE.findall(ligne):
                if len(hache) == LONGUEURS[nom.lower()]:
                    self.empreinte(hache)


def relever(type_: str, d: dict) -> Releve:
    r = Releve()
    match type_:
        case "processus":
            r.processus(d.get("nom"), d.get("ligne_de_commande"))
        case "zone_executable":
            r.processus(d.get("processus"))
            if d.get("programme"):
                r.appuyer(INJECTION)
        case "connexion":
            r.processus(d.get("processus"))
            if (distante := lire_adresse(d.get("adresse_distante"))) and distante.is_global:
                r.appuyer(INTERNET)
            _echange(r, d, "adresse_locale", "port_local", "adresse_distante", "port_distant")
        case "alerte":
            _alerte(r, d)
        case "evenement":
            r.machine(d.get("ordinateur"))
            r.texte(d.get("valeurs"))
        case "flux" | "session_tls" | "nom_demande" | "echange_web" | "fichier" | "echange":
            _reseau(r, type_, d)
        case "machine":
            r.adresse(d.get("adresse"))
            r.machine(d.get("nom"))
            for compte in _liste(d.get("comptes")):
                r.compte(compte)
            r.appuyer(IDENTIFIEE, "machine")
        case "adresse_externe":
            r.adresse(d.get("adresse"))
            if d.get("noms") and not d.get("inhabituel"):
                r.appuyer(NOMMEE)
            for nom in _liste(d.get("noms")):
                r.hote(nom)
        case "fichier_disque" | "changement_fichier":
            _fichier(r, type_, d)
        case "document" | "document_extrait":
            _document(r, d)
        case "courriel":
            _courriel(r, d)
        case "message":
            r.texte(d.get("texte"))
        case "fichier_en_ligne":
            r.empreinte(d.get("md5"))
            r.appuyer(TRANSMIS)
            r.nom_de_fichier(re.split(r"[\\/]", str(d.get("nom") or ""))[-1])
            r.compte(d.get("compte"))
        case "corbeille":
            r.chemin(d.get("chemin_origine"))
        case "fichier_ouvert":
            r.commande(d.get("cible"))
            r.commande(d.get("arguments"))
            r.compte(d.get("utilisateur"))
            r.machine(d.get("ordinateur"))
            if str(d.get("cible") or "").startswith("\\\\"):
                r.machine_ou_adresse(str(d["cible"])[2:].partition("\\")[0])
        case "tache_planifiee" | "service_windows" | "demarrage_automatique":
            r.commande(d.get("commande"))
            r.commande(d.get("arguments"))
            r.commande(d.get("bibliotheque"))
            r.appuyer(DEMARRAGE, "programme", "domaine", "adresse")
            r.compte(d.get("compte") or d.get("utilisateur"))
        case "programme_examine":
            r.nom_de_fichier(re.split(r"[\\/]", str(d.get("fichier") or ""))[-1])
            for champ in LONGUEURS:
                r.empreinte(d.get(champ))
            r.appuyer(EXAMINE)
        case "texte_programme":
            r.commande(d.get("texte"))
            r.adresse(str(d.get("texte") or "").partition(":")[0])
            r.appuyer(EXAMINE)
            # Tout programme cite des sites connus en clair ; il n'en cache pas sans raison.
            if str(d.get("nature")).startswith(("déchiffré", "construit")):
                r.appuyer(TEXTE_CACHE)
        case "requete_web":
            # Tout Internet visite un serveur : une adresse publique n'y est pas un indice.
            if adresse := lire_adresse(d.get("origine")):
                r.ajouter("adresse", str(adresse), *([ATTAQUE_WEB] if d.get("indices") else []))
        case "visite_web":
            r.lien_web(d.get("adresse"))
            r.compte(d.get("utilisateur"))
        case "telechargement_web":
            r.lien_web(d.get("adresse"))
            r.chemin(d.get("cible"))
            r.appuyer(TELECHARGEMENT)
        case "execution_programme":
            r.chemin(d.get("programme"))
            r.nom_de_fichier(str(d.get("programme") or "").rpartition("\\")[2])
            r.empreinte(d.get("sha1"))
        case "compte_windows":
            r.compte(d.get("nom"))
        case "saisie_windows":
            r.commande(d.get("valeur"))
            r.compte(d.get("utilisateur"))
            if str(d.get("valeur") or "").startswith("\\\\"):
                r.machine_ou_adresse(str(d["valeur"])[2:].partition("\\")[0])
        case "reglage_windows":
            if d.get("nom") == "Nom de l'ordinateur":
                r.machine(d.get("valeur"))
                r.appuyer(IDENTIFIEE)
    return r


def _liste(valeur: object) -> Iterator[str]:
    # Une longue liste finit par « et 12 autres ».
    texte = re.sub(r" et \d+ autres$", "", str(valeur or ""))
    return (x.strip() for x in texte.split(",") if x.strip())


def _echange(r: Releve, d: dict, a: str, port_a: str, b: str, port_b: str) -> None:
    source, cible = lire_adresse(d.get(a)), lire_adresse(d.get(b))
    r.adresse(source)
    r.adresse(cible)
    # Les deux bouts et les deux ports désignent une seule connexion, dans un sens ou dans l'autre.
    if source and cible and d.get(port_a) and d.get(port_b):
        bouts = sorted((f"{source} port {d[port_a]}", f"{cible} port {d[port_b]}"))
        r.ajouter("connexion", " et ".join(bouts))


def _reseau(r: Releve, type_: str, d: dict) -> None:
    _echange(r, d, "origine", "port_origine", "destination", "port_destination")
    match type_:
        case "nom_demande":
            r.hote(d.get("nom"))
        case "session_tls":
            r.hote(d.get("serveur"))
        case "echange_web":
            r.hote(d.get("hote"))
            nom = unquote(str(d.get("adresse") or "").partition("?")[0]).rpartition("/")[2]
            # Un site ordinaire envoie des scripts à chaque page.
            if not nom.lower().endswith(".js"):
                r.nom_de_fichier(nom)
                if d.get("statut") == 200:
                    r.appuyer(TELECHARGEMENT, "programme")
        case "fichier":
            nom = re.split(r"[\\/]", str(d.get("nom") or ""))[-1]
            r.nom_de_fichier(nom)
            for champ in LONGUEURS:
                r.empreinte(d.get(champ))
            if re.search(r"dosexec|x-executable|x-msi", str(d.get("genre") or "")):
                r.appuyer(TELECHARGEMENT)


def _fichier(r: Releve, type_: str, d: dict) -> None:
    if d.get("nature") == "dossier":
        return
    if type_ == "changement_fichier":
        noms = [d.get("nom"), d.get("ancien_nom")]
        dossier = f"{d.get('dossier') or ''}/"
    else:
        chemin = str(d.get("chemin") or "")
        dossier, _, nom = chemin.rpartition("/")
        dossier, noms = dossier + "/", [nom.partition(":")[0]]
    dossier = dossier.replace("/", "\\")
    for nom in noms:
        r.nom_de_fichier(nom, dossier)
    r.empreinte(d.get("sha256"))
    if _inhabituel(dossier):
        r.appuyer(DOSSIER, "empreinte")
    if d.get("efface"):
        r.appuyer(EFFACE)


def _document(r: Releve, d: dict) -> None:
    chemin = str(d.get("fichier") or d.get("chemin") or "")
    r.empreinte(d.get("sha256"))
    contenu = d.get("contenu")
    personnel = (
        CONTENU_PERSONNEL.search(contenu) if contenu else EXTENSION_PERSONNELLE.search(chemin)
    )
    if personnel and not DU_SYSTEME.search(chemin):
        r.appuyer(DOCUMENT)
        if d.get("extension_trompeuse"):
            r.appuyer(DEGUISE)
    if d.get("courriel_sujet") or d.get("courriel_de"):
        r.appuyer(TRANSMIS)
    if d.get("efface"):
        r.appuyer(EFFACE)
    r.nom_de_fichier(re.split(r"[\\/]", chemin)[-1])


def _courriel(r: Releve, d: dict) -> None:
    r.adresse(d.get("adresse_ip"))
    for champ in ("de", "a", "cc", "cci"):
        for adresse in ADRESSE_DE_COURRIEL.findall(str(d.get(champ) or "")[:8000]):
            r.compte(adresse)
    for lien in str(d.get("liens") or "")[:40_000].splitlines():
        if lien.startswith("http"):
            r.lien_web(lien)
    for nom in str(d.get("pieces") or "").splitlines():
        r.nom_de_fichier(nom)


def _alerte(r: Releve, d: dict) -> None:
    r.machine(d.get("ordinateur"))
    _echange(r, d, "origine", "port_origine", "destination", "port_destination")
    details = str(d.get("details") or "")[:40_000]
    r.texte(details)
    for nom, valeur in CHAMP.findall(details):
        valeur = valeur.strip()
        if nom in CHAMPS_DE_COMPTE:
            r.compte(valeur)
        elif "Ip" in nom or nom.endswith(("Address", "Workstation")):
            r.adresse(valeur)
        r.commande(valeur)
        r.empreinte(valeur)
    if d.get("gravite") in ("critical", "high"):
        r.appuyer(ALERTE)
