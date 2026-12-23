# Lire les journaux des serveurs web

**But** : dire qui a visité un serveur web, ce qui a été demandé et ce qui ressemble à une attaque, à
partir d'un journal déposé ou d'un disque. Le dossier validé prévoit la lecture des journaux ; seuls
ceux de Windows l'étaient.

## Ce qui est livré

- Moteur `moteurs/web`, isolé et sans réseau : Apache, nginx, IIS, fichiers seuls, `.gz`, `.zip`, `.tar`.
- Moteur disque : ces journaux sortent de l'image, sur NTFS comme sous Linux, et deviennent une
  preuve reliée au disque, à la demande de l'analyste.
- Interface : visiteurs, requêtes, chronologie, liens et phrases du rapport.

## Mesures

**Cas de réglage**, « Web Server Case » d'Ali Hadi (7 716 requêtes). Les règles ont été écrites en
connaissant sa solution publiée : ce cas montre qu'elles marchent, pas qu'elles se généralisent.

| Fait publié | Retrouvé |
|---|---|
| Adresse de l'attaquant, 192.168.56.102 | En tête des visiteurs, 4 398 requêtes |
| Injection SQL par sqlmap | Oui, outil et injections |
| Quatre scripts `tmp….php` déposés par sqlmap | Oui, tous les quatre |
| Lecture de fichiers par `/fi/` | Oui |
| Portes dérobées `phpshell.php`, `phpshell2.php`, `c99.php` | Oui, avec les commandes passées dans l'adresse |
| Commandes par le formulaire `/exec/` | Requêtes visibles, sans indice : le journal ne garde pas ce qu'un formulaire envoie |
| Comptes Windows créés | Hors de ce journal : le moteur disque les lit dans le registre |

Une adresse de la machine elle-même (`::1`) est aussi signalée : le propriétaire y essayait des failles.

**Fausses alertes**, sur d'autres journaux publics :

| Journal | Requêtes | Signalées à tort | Remarque |
|---|---|---|---|
| Exemple d'Elastic | 10 000 | 4, puis 0 | `file://` au milieu d'un chemin : la règle exige maintenant une valeur de paramètre |
| SecRepo, 15 jours d'octobre 2026 | 20 765 | 0 | A montré des oublis : code PHP, fichiers sensibles, exploration. Règles ajoutées |
| SecRepo, 9 jours de novembre 2026, jamais vus | 27 107 | 0 visiteur sur 20 signalés | 58 autres visiteurs demandaient des scripts à ce site qui n'en a pas, sans être signalés. Règles laissées telles quelles |

Les 58 oublis sont presque tous une ou deux demandes d'une page absente. Les signaler signalerait
aussi chaque lien mort. Jugement fait à la main par Claude, sur les adresses demandées.

## Limites

- Journal des erreurs, formats personnalisés et journaux JSON non lus.
- Le corps des requêtes POST n'est pas dans ces journaux.
- IIS et nginx sont essayés sur des lignes fabriquées, pas sur un vrai cas.

Sources : Ali Hadi, « Web Server Case » (archive.org) ; Elastic, dépôt `examples` (Apache 2.0) ;
SecRepo.com, Mike Sconzo (CC BY 4.0). Aucun de ces fichiers n'est dans le dépôt.
