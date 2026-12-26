export interface Explication {
  titre: string;
  /** Pour un repère de la frise. */
  court: string;
  sens: string;
  faire: string;
}

const journalVide: Explication = {
  titre: "Un journal de Windows a été vidé",
  court: "Journal vidé",
  sens: "Quelqu'un a effacé un journal d'événements. C'est parfois une maintenance, et c'est aussi une façon de cacher ce qui s'est passé avant.",
  faire: "Notez le compte et l'heure, puis cherchez ce qui a précédé dans les autres sources : disque, mémoire, réseau.",
};
const serviceScript: Explication = {
  titre: "Un service lance un script ou une commande",
  court: "Service suspect",
  sens: "Un service de Windows démarre seul, souvent avec tous les droits. En général il lance un programme installé. Ici, il lance PowerShell, un script ou une commande, ce que font beaucoup d'outils d'attaque.",
  faire: "Lisez la commande entière du service, puis cherchez qui l'a installé et ce qui s'est lancé juste après.",
};
const serviceNom: Explication = {
  titre: "Un service porte un nom qui semble tiré au hasard",
  court: "Service au nom étrange",
  sens: "Certains outils d'attaque installent un service au nom aléatoire pour lancer leur programme. Un logiciel légitime peut aussi avoir un nom de ce genre.",
  faire: "Comparez le nom et le chemin du fichier avec les logiciels installés sur cette machine.",
};
const powershellTelecharge: Explication = {
  titre: "PowerShell télécharge du code et le lance",
  court: "PowerShell télécharge",
  sens: "PowerShell est un outil normal de Windows. Une commande qui télécharge un contenu puis l'exécute aussitôt sert très souvent à faire entrer un programme malveillant.",
  faire: "Relevez l'adresse contactée, puis cherchez-la dans une capture réseau ou dans l'historique des autres preuves.",
};
const powershellCache: Explication = {
  titre: "Une commande PowerShell est brouillée ou codée",
  court: "PowerShell codé",
  sens: "La commande contient du texte codé ou des caractères inhabituels. Cela sert souvent à cacher ce qu'elle fait, mais quelques outils d'administration le font aussi.",
  faire: "Regardez quel programme l'a lancée. Le texte codé se décode à part pour lire la vraie commande.",
};
const powershellOffensif: Explication = {
  titre: "Une commande d'un outil d'attaque PowerShell a été vue",
  court: "Outil d'attaque PowerShell",
  sens: "Le nom de la commande ou du script est celui d'un outil connu, utilisé pour explorer un réseau, voler des mots de passe ou prendre des droits. Un test de sécurité autorisé laisse la même trace.",
  faire: "Vérifiez si un test de sécurité était prévu. Sinon, relevez le compte et tout ce qu'il a lancé dans la même heure.",
};
const voleurDeMotsDePasse: Explication = {
  titre: "La mémoire des mots de passe a été copiée",
  court: "Vol de mots de passe",
  sens: "Le programme LSASS de Windows garde en mémoire de quoi se connecter à la place des personnes. Le copier est une façon classique de voler des mots de passe.",
  faire: "Cherchez le programme qui a fait la copie et le fichier obtenu. Les comptes connectés à cette machine sont à considérer comme exposés.",
};
const antivirusOutil: Explication = {
  titre: "L'antivirus a reconnu un outil d'attaque",
  court: "Outil d'attaque reconnu",
  sens: "Même si l'antivirus l'a bloqué, l'outil est arrivé sur la machine. Il faut comprendre comment.",
  faire: "Lisez le nom de la menace, le chemin du fichier et l'action de l'antivirus, puis cherchez l'arrivée de ce fichier.",
};
const defender: Explication = {
  titre: "Windows Defender a détecté un programme malveillant",
  court: "Détection de Defender",
  sens: "L'antivirus de Windows a signalé un fichier dangereux. La détection dit qu'il était présent, pas forcément qu'il a été lancé.",
  faire: "Regardez si l'antivirus a réussi à le bloquer, puis cherchez le même fichier dans les autres preuves.",
};
const impacket: Explication = {
  titre: "Une commande a pu être lancée depuis une autre machine",
  court: "Commande à distance",
  sens: "La forme de la commande ressemble à celle d'outils connus, comme Impacket ou CrackMapExec, qui prennent le contrôle d'une machine Windows par le réseau.",
  faire: "Cherchez quelle machine s'est connectée juste avant, et avec quel compte.",
};
const porteAccueil: Explication = {
  titre: "Une porte dérobée est possible sur l'écran de connexion",
  court: "Porte dérobée",
  sens: "Un outil d'accessibilité de l'écran de connexion a été détourné. Une personne devant cet écran peut alors obtenir une fenêtre de commande sans mot de passe.",
  faire: "Regardez quel programme a remplacé l'outil et quand le réglage a changé.",
};
const uac: Explication = {
  titre: "Un programme a contourné la demande d'autorisation de Windows",
  court: "Droits obtenus sans accord",
  sens: "Windows demande une confirmation avant de donner les droits d'administrateur. Cet outil sert à les obtenir sans que la question s'affiche.",
  faire: "Regardez ce que le programme a lancé ensuite avec ces droits.",
};
const audit: Explication = {
  titre: "Windows a cessé de noter certains événements",
  court: "Surveillance coupée",
  sens: "L'enregistrement d'événements importants a été désactivé. Après ce moment, les journaux peuvent être incomplets.",
  faire: "Notez l'heure : un silence des journaux après elle ne prouve pas qu'il ne s'est rien passé.",
};
const cobalt: Explication = {
  titre: "Un service ressemble à ceux d'un outil de prise de contrôle",
  court: "Prise de contrôle",
  sens: "La façon dont le service est installé est celle de Cobalt Strike ou de Meterpreter, deux outils de prise de contrôle à distance utilisés dans les attaques et dans les tests de sécurité.",
  faire: "Traitez cette machine en priorité : cherchez la première connexion de l'outil et les autres machines touchées.",
};
const mimikatz: Explication = {
  titre: "Mimikatz, un outil de vol de mots de passe, a été lancé",
  court: "Mimikatz lancé",
  sens: "La commande contient des mots propres à Mimikatz. Cet outil lit les mots de passe et les tickets de connexion gardés par Windows.",
  faire: "Relevez le compte et l'heure, puis cherchez où les comptes de cette machine se sont connectés ensuite.",
};

/** Ce que veulent dire les règles les plus fréquentes, écrit d'avance à partir de leur description.
 * La clé est le titre exact de la règle. Une règle absente d'ici garde son nom, et l'écran le dit. */
export const lexique: Partial<Record<string, Explication>> = {
  "Log Cleared": { ...journalVide, titre: "Le journal de sécurité de Windows a été vidé" },
  "Important Log File Cleared": journalVide,
  "Suspicious Eventlog Clearing or Configuration Change Activity": {
    ...journalVide,
    titre: "Une commande a vidé ou modifié les journaux de Windows",
    sens: "Une commande a effacé des journaux d'événements ou changé leur réglage. C'est parfois une maintenance, et c'est aussi une façon de cacher ses traces.",
  },
  "Important Windows Event Auditing Disabled": audit,
  "Suspicious Service Path": serviceScript,
  "PowerShell Scripts Installed as Services": serviceScript,
  "PowerShell Scripts Installed as Services - Security": serviceScript,
  "PowerShell as a Service in Registry": serviceScript,
  "Suspicious Service Installation Script": serviceScript,
  "Suspicious Service Installation": serviceScript,
  "Suspicious Service Name": serviceNom,
  "CobaltStrike Service Installations - System": cobalt,
  "CobaltStrike Service Installations - Security": cobalt,
  "Meterpreter or Cobalt Strike Getsystem Service Installation - System": cobalt,
  "PowerShell Download and Execution Cradles": powershellTelecharge,
  "Suspicious PowerShell Download and Execute Pattern": powershellTelecharge,
  "Base64 Encoded PowerShell Command Detected": powershellCache,
  "Potential PowerShell Command Line Obfuscation": powershellCache,
  "Suspicious Encoded PowerShell Command Line": powershellCache,
  "Suspicious PowerShell Encoded Command Patterns": powershellCache,
  "Malicious PowerShell Scripts - PoshModule": powershellOffensif,
  "Malicious PowerShell Commandlets - ProcessCreation": powershellOffensif,
  "Malicious PowerShell Commandlets - ScriptBlock": powershellOffensif,
  "LSASS Process Memory Dump Files": voleurDeMotsDePasse,
  "LSASS Process Memory Dump Creation Via Taskmgr.EXE": voleurDeMotsDePasse,
  "Potential Credential Dumping Via LSASS Process Clone": voleurDeMotsDePasse,
  "Process Memory Dump Via Comsvcs.DLL": {
    titre: "La mémoire d'un programme a été copiée dans un fichier",
    court: "Mémoire copiée",
    sens: "Un composant de Windows a servi à copier la mémoire d'un programme. Cette méthode vise le plus souvent LSASS, qui garde de quoi se connecter à la place des personnes.",
    faire: "Cherchez quel programme a été copié et où est allé le fichier.",
  },
  "HackTool - Mimikatz Execution": mimikatz,
  "HackTool - Mimikatz Kirbi File Creation": {
    titre: "Un fichier typique d'un voleur de mots de passe a été écrit",
    court: "Fichier de Mimikatz",
    sens: "Mimikatz écrit ce genre de fichier. S'il se termine par .kirbi, il contient un ticket : de quoi se connecter à la place de quelqu'un, sans son mot de passe.",
    faire: "Regardez quel programme a écrit le fichier et ce qui s'est lancé dans la minute d'avant.",
  },
  "Dumping of Sensitive Hives Via Reg.EXE": {
    titre: "Une partie sensible du registre de Windows a été copiée",
    court: "Registre copié",
    sens: "Les parties SAM, SECURITY et SYSTEM du registre permettent, une fois réunies, de retrouver les mots de passe des comptes de la machine.",
    faire: "Cherchez où la copie a été écrite et si elle a quitté la machine.",
  },
  "Successful Overpass the Hash Attempt": {
    titre: "Une connexion ressemble à l'usage d'un mot de passe volé",
    court: "Mot de passe volé utilisé",
    sens: "Ce type de connexion apparaît quand un outil se sert de l'empreinte d'un mot de passe. La commande normale « runas /netonly » laisse la même trace.",
    faire: "Demandez si la personne a lancé cette commande. Sinon, suivez ce compte sur les autres machines.",
  },
  "Antivirus - Password Dumper Signature": {
    ...antivirusOutil,
    titre: "L'antivirus a reconnu un voleur de mots de passe",
    court: "Voleur de mots de passe",
  },
  "Antivirus - Hacktool Signature": antivirusOutil,
  "Defender Alert (High)": defender,
  "Defender Alert (Severe)": defender,
  "Metasploit SMB Authentication": {
    titre: "Une machine nommée comme un outil d'attaque s'est connectée",
    court: "Connexion d'un outil d'attaque",
    sens: "Le nom de la machine ou la forme de la connexion est celle de Metasploit, un outil qui essaie d'entrer dans d'autres machines. Beaucoup de lignes à la suite peuvent être des essais de mots de passe.",
    faire: "Regardez si une des connexions a réussi, puis cherchez l'adresse de départ.",
  },
  "HackTool - CrackMapExec Execution Patterns": impacket,
  "HackTool - Potential Impacket Lateral Movement Activity": impacket,
  "Suspicious Redirection to Local Admin Share": impacket,
  "Possible Impacket SecretDump Remote Activity": {
    titre: "Des mots de passe ont pu être copiés depuis une autre machine",
    court: "Mots de passe copiés à distance",
    sens: "L'accès ressemble à celui de l'outil Impacket secretsdump, qui lit à distance les secrets d'une machine Windows.",
    faire: "Cherchez la machine et le compte à l'origine de l'accès, puis ce que ce compte a fait ensuite.",
  },
  "SMB Create Remote File Admin Share": {
    titre: "Un fichier a été écrit par le réseau dans un dossier réservé",
    court: "Fichier écrit à distance",
    sens: "Les partages d'administration comme C$ donnent accès au disque depuis une autre machine. Les administrateurs s'en servent, et les attaques aussi, pour déposer un programme.",
    faire: "Relevez le nom du fichier et la machine d'origine, puis cherchez si ce fichier a été lancé.",
  },
  "Suspicious PsExec Execution": {
    titre: "Un outil d'exécution à distance a servi de façon inhabituelle",
    court: "Exécution à distance",
    sens: "PsExec lance des commandes sur une autre machine. Ici, le nom de son service a été changé ou n'est pas celui de l'outil habituel.",
    faire: "Cherchez la machine d'origine et la commande lancée.",
  },
  "Suspicious Child Process Of SQL Server": {
    titre: "La base de données a lancé un programme",
    court: "SQL Server lance un programme",
    sens: "SQL Server n'a presque jamais à lancer une fenêtre de commande. Cela peut venir d'une attaque du site ou de la base.",
    faire: "Lisez la commande lancée et cherchez les requêtes reçues par la base au même moment.",
  },
  "Suspicious Microsoft Office Child Process": {
    titre: "Un document Office a lancé un programme",
    court: "Document piégé possible",
    sens: "Word ou Excel n'ont en général pas à lancer une fenêtre de commande ou un script. Un document piégé le fait.",
    faire: "Cherchez quel document était ouvert et comment il est arrivé.",
  },
  "HackTool - UACMe Akagi Execution": uac,
  "TrustedPath UAC Bypass Pattern": uac,
  "Bypass UAC Using DelegateExecute": uac,
  "Sticky Key Like Backdoor Usage - Registry": porteAccueil,
  "Sticky Key Like Backdoor Execution": porteAccueil,
  "Powerview Add-DomainObjectAcl DCSync AD Extend Right": {
    titre: "Un compte a reçu le droit de copier tous les mots de passe du domaine",
    court: "Droit très sensible donné",
    sens: "Ce droit permet de demander à un contrôleur de domaine les empreintes des mots de passe de tous les comptes. Il ne devrait appartenir qu'à très peu de comptes.",
    faire: "Vérifiez quel compte l'a reçu et qui l'a donné. Le changement peut avoir servi à revenir plus tard.",
  },
  "Active Directory User Backdoors": {
    titre: "Un compte permet peut-être d'agir au nom d'un autre",
    court: "Compte détourné",
    sens: "Un réglage du domaine a changé et peut permettre d'utiliser le compte de quelqu'un sans son mot de passe.",
    faire: "Regardez quel compte a été modifié, par qui, et si une demande d'administration l'explique.",
  },
  "AD Privileged Users or Groups Reconnaissance": {
    titre: "Quelqu'un a cherché les comptes les plus puissants du domaine",
    court: "Comptes puissants recherchés",
    sens: "Une liste de comptes ou de groupes d'administrateurs a été demandée. Un outil d'administration peut le faire, et c'est aussi une étape courante d'une attaque.",
    faire: "Regardez quel compte a fait la demande et s'il a une raison d'administrer le domaine.",
  },
  "Whoami.EXE Execution From Privileged Process": {
    titre: "Un compte très puissant a demandé qui il était",
    court: "Vérification des droits",
    sens: "La commande whoami affiche le compte utilisé. Lancée avec tous les droits, elle montre souvent que quelqu'un vérifie ce qu'il vient d'obtenir.",
    faire: "Regardez ce qui a été lancé juste avant et juste après.",
  },
  "User Added To Local Admin Grp": {
    titre: "Un compte est devenu administrateur de la machine",
    court: "Nouvel administrateur",
    sens: "Le compte a été ajouté au groupe des administrateurs. Le journal ne donne pas toujours son nom, seulement son numéro (SID).",
    faire: "Retrouvez le nom du compte, puis vérifiez que l'ajout était voulu.",
  },
  "Hidden User Account Created": {
    titre: "Un compte caché a été créé",
    court: "Compte caché",
    sens: "Le nom du compte se termine par $, comme celui d'une machine. Windows ne le montre pas dans ses listes habituelles.",
    faire: "Vérifiez s'il s'agit d'une vraie machine du réseau. Sinon, cherchez où ce compte s'est connecté.",
  },
  "RDP Login from Localhost": {
    titre: "Une connexion au Bureau à distance vient de la machine elle-même",
    court: "Bureau à distance détourné",
    sens: "Se connecter à sa propre machine par le Bureau à distance est rare. Cela arrive quand la connexion passe par un tunnel qui cache sa vraie origine.",
    faire: "Cherchez un programme de tunnel et les connexions sortantes au même moment.",
  },
  "New RUN Key Pointing to Suspicious Folder": {
    titre: "Un programme d'un dossier inhabituel se lancera à chaque ouverture",
    court: "Démarrage automatique",
    sens: "Une clé du registre lance ce programme à chaque connexion. Son dossier n'est pas un endroit normal pour un logiciel installé.",
    faire: "Examinez le fichier désigné et cherchez quand il est arrivé.",
  },
  "Shadow Copies Deletion Using Operating Systems Utilities": {
    titre: "Les copies de secours de Windows ont été supprimées",
    court: "Copies de secours effacées",
    sens: "Windows garde d'anciennes versions des fichiers. Les effacer empêche de les récupérer : les rançongiciels le font souvent avant de chiffrer.",
    faire: "Cherchez des fichiers renommés ou chiffrés juste après, et protégez les sauvegardes.",
  },
  "Tamper Windows Defender - ScriptBlockLogging": {
    titre: "Un script a voulu affaiblir l'antivirus de Windows",
    court: "Antivirus affaibli",
    sens: "La commande coupe une partie de Windows Defender ou lui dit de laisser passer des menaces.",
    faire: "Notez l'heure, puis regardez ce qui est arrivé ou s'est lancé ensuite.",
  },
};
