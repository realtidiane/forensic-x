"""Signale ce qui, dans une requête, ressemble à une attaque. Un indice n'est pas une preuve.

Les règles sont courtes et lisibles : elles disent quoi regarder d'abord, pas ce qui s'est passé."""

import re
from functools import lru_cache
from urllib.parse import unquote_plus

EXAMINE_MAX = 4_000
LOGICIELS = re.compile(
    r"\b(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|dirb|feroxbuster|ffuf|wfuzz|wpscan"
    r"|nuclei|acunetix|nessus|openvas|hydra|havij|arachni|whatweb|metasploit|commix|w3af|zmeu"
    r"|jorgee)\b",
    re.IGNORECASE,
)
SCRIPT = r"(?:php\d?|phtml|asp|aspx|ashx|jsp|jspx|cgi)"
APPEL = re.compile(rf"\.{SCRIPT}(?:[/?]|$)", re.IGNORECASE)
COMMANDES = (
    r"(?:cat|ls|dir|type|id|whoami|wget|curl|nc|ncat|bash|sh|cmd|powershell|net|netsh|ping|uname"
    r"|ipconfig|ifconfig|systeminfo|tasklist|python\d?|perl|certutil)"
)
ADRESSE = {
    "injection SQL": (
        r"\bunion\b.{0,40}?\bselect\b|\binformation_schema\b|\binto\s{1,5}(?:out|dump)file\b"
        r"|\bload_file\s{0,5}\(|\bsleep\s{0,5}\(\s{0,5}\d|\bbenchmark\s{0,5}\(|\bwaitfor\s{1,5}delay\b"
        r"|\bxp_cmdshell\b|['\")]\s{0,5}(?:or|and)\s{1,5}[\w'\"(]{1,20}\s{0,5}(?:=|like|<|>)"
        r"|\b(?:or|and)\s{1,5}(\d{1,10})\s{0,5}=\s{0,5}\1\b"
    ),
    "lecture de fichiers du serveur": (
        r"\.{2,4}[\\/]{1,2}\.{2,4}[\\/]|/etc/(?:passwd|shadow|hosts)\b|/proc/self/|\bwin\.ini\b|\bboot\.ini\b"
        r"|=\s{0,3}[a-z]:[\\/]|\bphp://(?:input|filter)|=\s{0,3}file://"
    ),
    "script injecté dans une page": (
        r"<\s{0,3}script\b|\bjavascript:|\bon(?:error|load|mouseover)\s{0,3}="
    ),
    "commande du système": (
        rf"(?:;|\||&&|`|\$\()\s{{0,3}}{COMMANDES}(?:\s|\)|`|;|\||&|$)"
        r"|[?&](?:cmd|exec|command|execute|shell)=[^&]"
    ),
    "code PHP injecté": (
        r"<\?(?:php|=)|\bfile_put_contents\b|\bcall_user_func|\b(?:eval|base64_decode)\s{0,3}\("
    ),
    "fichier sensible demandé": (
        r"/\.(?:env|git|svn|aws|ssh|htpasswd|DS_Store)\b|/wp-config\.php[.~_][^?]"
    ),
    "script appelé dans un dossier de dépôt": (
        rf"/(?:uploads?|files?|images?|media|tmp|temp)/[^?]{{0,300}}\.{SCRIPT}\b"
    ),
    "nom d'une porte dérobée connue": (
        r"/[^/?]{0,60}(?:c99|r57|b374k|wso\d{0,3}|phpshell|webshell|weevely)[^/?]{0,40}"
        rf"\.(?:{SCRIPT}|zip|txt)\b"
    ),
}  # fmt: skip
PARTOUT = {"faille connue (Log4Shell, Shellshock)": r"\$\{jndi:|\(\)\s{0,3}\{\s{0,3}:?;"}
REGLES = {nom: re.compile(motif, re.IGNORECASE) for nom, motif in (ADRESSE | PARTOUT).items()}


def est_script(adresse: str) -> bool:
    return bool(APPEL.search(adresse[:EXAMINE_MAX]))


def _clair(texte: str) -> str:
    """Un attaquant code souvent deux fois son adresse pour passer inaperçu."""
    return unquote_plus(unquote_plus(texte[:EXAMINE_MAX], errors="replace"), errors="replace")


@lru_cache(maxsize=50_000)
def chercher(adresse: str, logiciel: str | None, page_precedente: str | None) -> tuple[str, ...]:
    trouves = []
    if logiciel and (m := LOGICIELS.search(logiciel[:EXAMINE_MAX])):
        trouves.append(f"outil d'attaque ou de test : {m[1].lower()}")
    clair = _clair(adresse)
    trouves += [nom for nom in ADRESSE if REGLES[nom].search(clair)]
    ailleurs = " ".join((clair, logiciel or "", page_precedente or ""))
    trouves += [nom for nom in PARTOUT if REGLES[nom].search(ailleurs)]
    return tuple(trouves)
