# Moteur des programmes suspects : capa, YARA et FLOSS

Examine un fichier suspect **sans jamais le lancer** et rend, au
[format commun](../../docs/format-analyses.md), son identité, les règles qu'il déclenche, ce que son
code sait faire et ses textes utiles.

**Entrée** : un programme, un script ou un document, jusqu'à 200 Mo, ou une archive `.zip` d'au plus
20 fichiers, au besoin avec le mot de passe `infected`, convenu entre analystes.

| Outil | Ce qu'il apporte |
|---|---|
| [capa](https://github.com/mandiant/capa) 10.0.0 (Apache 2.0) et ses règles | Capacités du code, avec les techniques MITRE ATT&CK |
| [YARA-X](https://github.com/VirusTotal/yara-x) 1.25.0 (BSD) | Comparaison aux 10 867 règles de [YARA Forge](https://github.com/YARAHQ/yara-forge), du 20 décembre 2026 |
| [FLOSS](https://github.com/mandiant/flare-floss) 3.2.0 (Apache 2.0) | Textes que le programme déchiffre ou construit |
| [pefile](https://github.com/erocarrera/pefile) (MIT) | Identité d'un programme Windows |

Chaque règle YARA garde son auteur, sa source et sa licence, rendus avec le constat. Certaines n'ont
pas de licence déclarée : elles sont téléchargées à la construction et ne doivent pas être rediffusées
avec la plateforme.

## Ce que l'analyste doit savoir

- Aucun programme n'est lancé. Pour trouver des textes cachés, FLOSS **simule** quelques fonctions
  instruction par instruction, en Python : rien n'atteint le processeur ni le système.
- Une règle YARA reconnue est un indice. Certaines décrivent un usage courant. Aucune règle reconnue ne
  prouve pas que le programme est sain.
- Une capacité dit ce que le code **sait** faire, pas ce qu'il a fait. Un programme honnête en a aussi.
- Un programme compressé ou chiffré cache presque tout : `compresse` le signale, d'après le désordre
  de son code, et capa prévient que son étude est incomplète.
- La date, l'éditeur et la description sont écrits par l'auteur du fichier. La signature est seulement
  vue, pas vérifiée : il faudrait des certificats à jour.
- capa lit les programmes Windows, .NET et Linux sur processeur x86. Les documents, les scripts et les
  programmes ARM ne passent que par YARA et la recherche de textes.
- Au-delà de 16 Mo, ou après 20 minutes, le code n'est plus étudié : le message le dit.
- Les règles datent de la construction de l'image. Leurs versions sont fixées dans
  `installer_regles.sh`.

## Essais

`uv run pytest`, puis `tests/essai.sh` : le conteneur, sans réseau, est comparé à capa lancé seul sur
un programme public et honnête.
