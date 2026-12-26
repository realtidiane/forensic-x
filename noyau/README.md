# Noyau

Transmet les demandes d'analyse aux moteurs et garde leurs constats dans sa propre base.

- **Accès** : le noyau ne décide de rien. Il présente au registre le jeton de la personne, et le
  registre répond ou refuse.
- **Journal** : la demande est inscrite par le registre avant de partir au moteur. La fin l'est
  aussi, avec l'empreinte du manifeste, qui contient celle de chaque sortie.
- **Moteurs** : échange par dossiers, décrit dans [format-analyses.md](../docs/format-analyses.md).
  Leurs résultats sont traités comme hostiles.

Le noyau ne voit ni le coffre, ni les copies de travail, ni les clés.

## Liens entre preuves

Après chaque analyse, `elements.py` relève dans les constats les adresses, domaines, programmes,
empreintes, comptes et noms de machine. `liens.py` rapproche les preuves d'une affaire qui en ont en
commun.

| Élément | Point d'appui exigé pour proposer un lien |
| --- | --- |
| Adresse IP | Adresse d'Internet que la capture ne montre pas comme un site connu par son nom, citée par une alerte grave, ou même connexion dans deux preuves |
| Domaine | Source d'un téléchargement, ou cité par une alerte grave |
| Programme | Téléchargé, relié à Internet, injecté, dans un dossier inhabituel, ou cité par une alerte grave |
| Empreinte | Téléchargée, injectée, effacée, dans un dossier inhabituel, ou citée par une alerte grave |
| Compte | Cité par une alerte grave |
| Machine | Nommée par son propre registre ou par ses échanges sur le réseau |

- Deux outils sur la même preuve ne se confirment pas : ils lisent les mêmes octets. Un disque et les
  journaux qui en sont sortis non plus.
- Une alerte seule ne suffit pas si les preuves sont à plus d'un jour l'une de l'autre.
- Un lien n'a pas de note. Il montre ses points d'appui, ce qui le fragilise et ses constats.
- L'avis d'un analyste n'existe que dans le journal du registre, avec l'empreinte du lien. Si le lien
  change ensuite, l'écran demande de le relire.
- Quand la lecture change, augmenter `VERSION` dans `elements.py` : les analyses déjà faites sont
  relues seules. Quand une règle change, augmenter `VERSION_REGLES` dans `liens.py`.

## Pistes à vérifier

`pistes.py` propose quelques vérifications par des règles fixes, calculées à chaque lecture : rien n'est
enregistré ni inscrit au journal, et rien n'entre dans le rapport. Une règle nouvelle se mesure d'abord, avec
`outils/pistes/`, sur des affaires qui n'ont pas servi à la régler.

## Rapport

`rapport.py` assemble le rapport d'une affaire. Il fonctionne sans IA.

- Une phrase cite au moins un constat de l'affaire. Elle n'existe que dans le journal du registre,
  avec l'empreinte des constats cités : si l'un d'eux change, la phrase est signalée et la validation
  refusée. Elle ne se modifie pas : elle se retire.
- Une adresse, une date, un nom de fichier ou un nombre absent des constats cités est signalé, à
  l'écran et dans le rapport. Ce contrôle ne juge pas le sens de la phrase.
- `redaction.py` met chaque constat en une phrase, par des règles fixes et sans rien en déduire.
  L'analyste peut partir de ce texte, puis le corrige.
- Le rapport validé est une page HTML autonome, sans script, gardée telle quelle. Son empreinte est au
  journal, et elle est comparée à chaque téléchargement.
- Les valeurs venues des preuves y sont du texte. Les caractères invisibles qui retournent un nom de
  fichier y sont montrés, par exemple `[U+202E]`.

## Essais

    uv sync
    FORENSICX_TEST_BASE=postgresql://postgres:test@localhost:5432/postgres uv run pytest
