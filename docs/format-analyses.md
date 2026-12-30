# Échange entre la plateforme et un moteur

Version 1. Toutes les dates sont en UTC, au format ISO 8601.

## Demande : `demandes/<analyse>.json`

Écrite par la plateforme, renommée une fois complète.

| Champ | Contenu |
| --- | --- |
| `version` | `1` |
| `fichier` | Chemin de la copie de travail, relatif au dossier des copies |
| `sha256` | Empreinte de l'original, vérifiée sur la copie avant l'analyse |
| `precisions` | Facultatif. Pour l'extraction seulement : le fichier voulu (`chemin`, `entree`, `partition`, `octets`, `efface`), tel que le moteur disque l'a listé |

Pour annuler, la plateforme écrit `demandes/<analyse>.annulation`, vide. Le moteur arrête l'outil,
efface les sorties inachevées et rend l'état `annulee`.

## Résultat : `resultats/<analyse>/`

| Fichier | Contenu |
| --- | --- |
| `etat.json` | `etat` : `en_cours`, `terminee`, `partielle`, `echouee` ou `annulee` ; `message` pour l'analyste ; `essais` |
| `bruts/` | Sorties de l'outil, non modifiées |
| `constats.jsonl` | Un constat par ligne, au format commun |
| `manifeste.json` | Outil, version, commandes, durée, codes de retour, empreinte de chaque fichier produit et des symboles utilisés |

`etat.json` est écrit en dernier : les autres fichiers sont complets quand l'état n'est plus
`en_cours`. `partielle` signifie qu'une commande au moins a échoué ; `message` dit laquelle.

Entre deux demandes, le moteur touche `resultats/.vivant`, vide, toutes les deux secondes environ.
Pendant une longue mise en route, il touche `resultats/.prepare` à la place.
Pendant une analyse, la date de ce fichier ne change pas.

## Constat

| Champ | Contenu |
| --- | --- |
| `type` | `processus`, `connexion`, `systeme`, `alerte`, `evenement`, ou un type réseau ou disque (voir plus bas) |
| `date`, `type_date` | Date principale et sa signification, ou `null` |
| `sources` | Fichier brut et numéro de ligne de chaque valeur, à partir de 0 |
| `donnees` | Valeurs de l'outil, sans interprétation |

Une `alerte` porte dans `donnees` : `gravite` (`critical`, `high`, `medium` ou `low`), `regle`,
`id_regle`, `auteurs_de_la_regle`, `techniques` (ATT&CK), `ordinateur`, `canal`, `evenement`,
`enregistrement`, `journal` et `details`. Les plus graves sont en tête. Une valeur absente vaut
`null` : une règle qui réunit plusieurs événements n'a pas de numéro d'enregistrement.

Un `evenement` porte dans `donnees` : `source`, `evenement`, `enregistrement`, `ordinateur`,
`utilisateur` (SID), `journal`, `resume`, `valeurs` et `recupere`. `lecture` vaut `hors Plaso` si le
moteur a lu lui-même un enregistrement que Plaso écarte ; il est alors sans `resume`. `type_date` vaut `creation` ou
`ecriture`.

Une `alerte` de Suricata a les mêmes champs communs (`gravite`, `regle`, `id_regle`,
`auteurs_de_la_regle`, `techniques`, `details`), avec `categorie`, `protocole`, `paquet` (numéro
dans la capture) et les adresses du réseau, à la place des champs propres à Windows.

Le moteur mémoire réunit en un constat les lignes de Volatility qui décrivent le même processus ou la
même connexion, et place d'abord les connexions vers Internet. Une `zone_executable` est de la
mémoire à la fois modifiable et exécutable : `pid`, `processus`, `adresse`, `octets`, `protection`,
`contenu` (premiers octets), `instructions`, et `programme`, vrai si elle commence comme un `.exe`.

Le moteur Zeek rend un constat par ligne des journaux de Zeek : `flux` (une connexion),
`nom_demande` (DNS), `echange_web`, `session_tls`, `certificat`, `fichier`, et `echange` pour les
autres protocoles. Leur `type_date` vaut `capture`. `origine`, `port_origine`, `destination`,
`port_destination` et `connexion` relient les constats d'une même connexion. Un `echange` porte le
nom du `journal` et ses valeurs en texte dans `details`.

Il ajoute deux types tirés de plusieurs journaux, sans date. Une `machine` porte `adresse`, `nom`,
`mac`, `domaine`, `comptes` (sessions accordées par Kerberos ou NTLM) et `personnes` (noms complets
que cette machine a demandés au domaine). Une `adresse_externe` porte `adresse`, `noms`, `ports`,
`inhabituel` (protocole hors de ses ports usuels), `duree_max_s`, `sens`, `machines`, `connexions`, `octets_envoyes`, `octets_recus`, `premiere` et `derniere` ;
`noms` vaut `null` si ni le DNS, ni une session chiffrée, ni une page web ne la nomme.
`octets_envoyes` se lit toujours depuis la machine du réseau surveillé. Leurs `sources` donnent au
plus 50 lignes.

Le moteur The Sleuth Kit rend dix-neuf types. Une `partition` porte `debut` (en secteurs), `octets`,
`description`, `systeme` et `nom` ; `systeme` vaut `null` si elle n'est pas lue. Sa date est celle
de son formatage, `formate_le`. Sur un volume FAT, cette date change aussi quand on renomme le volume :
`effaces_avant_formatage` compte les fichiers plus vieux, tous effacés et sans dossier, et la partition
n'a pas de date s'il vaut 0. Un `fichier_disque`
porte `chemin`, `nature`, `efface`, `entree_reutilisee`, `octets`, `cree_le`, `modifie_le`, `lu_le`,
`change_le`, `partition` et `entree`, et sous NTFS les dates du nom, `nom_cree_le` et
`nom_modifie_le`. Un programme porte aussi `sha256`, l'empreinte de son contenu. Sa date principale est sa création, à défaut sa dernière modification. Si les deux
diffèrent, une `modification_fichier` place aussi la seconde dans la chronologie. `heure_locale` dit
que les dates sont à l'heure de l'ordinateur, sans fuseau connu : le `+00:00` n'y veut rien dire. Un `journal_windows` porte `chemin`, `octets`,
`sha256`, `partition`, `entree` et `nom`, sa place dans `bruts/journaux-windows.zip`, l'archive que
la plateforme peut déposer comme preuve extraite. Un `changement_fichier` vient du journal des
changements de NTFS (`$UsnJrnl`) : `nom`, `ancien_nom`, `dossier`, `ancien_dossier`, `nature` et
`entree`. Son `type_date` vaut `creation`, `renommage` ou `effacement`. `dossier` est le chemin
actuel du dossier, ou `null` s'il a disparu.

`entree` désigne un fichier dans son volume : `NUMÉRO-128-M` dans la table de The Sleuth Kit,
`udf-SECTEUR` sur un disque UDF, `clicheK-NUMÉRO` dans le cliché de Windows n° K. Dans ce dernier
cas, `cliche_du` porte la date du cliché. Un `document_extrait` porte `chemin`, `nom` (sa place dans
`bruts/documents.zip`), `octets`, `sha256`, `partition`, `entree`, `efface` et `cliche_du`. Le nom
d'un membre est `volume-PARTITION/entree-ENTREE/chemin`, et son commentaire garde, en JSON,
`cree_le`, `modifie_le`, `efface`, `cliche_du` et `lu` : cet historique de navigateur est déjà rendu
par le moteur disque.

Le moteur d'extraction est le même programme, lancé autrement. Il rend un seul `fichier_extrait` :
`chemin`, `nom`, `octets`, `octets_attendus`, `sha256`, `partition`, `entree` et `efface`. Le fichier
est dans `bruts/fichier-extrait.zip`, que la plateforme peut déposer comme preuve extraite.

Trois types viennent de fichiers de Windows, gardés dans `bruts/traces-windows.zip` sous le nom
`volume-PARTITION/ENTREE`. Ils portent `chemin`, `partition`, `entree` et `sha256` de ce fichier. Une
`tache_planifiee` porte `nom`, `commande`, `arguments`, `dossier_de_travail`, `declencheurs`,
`compte`, `privileges_eleves`, `active`, `cachee`, `auteur`, `date_declaree` (heure de l'ordinateur,
en texte), `cree_le` et `modifie_le` ; plusieurs actions ou déclencheurs tiennent sur plusieurs
lignes. Une `visite_web` porte `adresse`, `titre`, `visites`, `utilisateur`, `navigateur` et
`profil`. Un `telechargement_web` porte `adresse`, `cible`, `octets`, `complet`, `page` et les mêmes
trois derniers champs.

Neuf types viennent du registre de Windows. Leurs `sources` donnent des lignes de
`bruts/registre.txt`, où chaque clé lue est transcrite : `ruche`, `cle`, `ecrite_le` et `valeurs`, en
hexadécimal si ce n'est ni un texte ni un nombre. Les ruches elles-mêmes ne sont pas gardées, et les
empreintes de mots de passe ne sont pas recopiées. Ils portent `chemin`, `partition`, `entree` et
`sha256` de la ruche, telle qu'elle est sur le disque.

- `execution_programme` : `programme`, `preuve`, `utilisateur`, `nombre`, `sha1`, `octets`, `editeur`.
  Pour `UserAssist` et `BAM`, `type_date` vaut `execution`. Pour `ShimCache`, il vaut `modification` :
  c'est la date du fichier. Pour `Amcache`, il vaut `inventaire`.
- `demarrage_automatique` : `nom`, `commande`, `emplacement`, `utilisateur`.
- `service_windows` : `nom`, `nom_affiche`, `commande`, `bibliotheque`, `demarrage`, `compte`,
  `pilote`.
- `compte_windows` : `nom`, `numero`, `administrateur`, `desactive`, `connexions`,
  `derniere_connexion`, `dernier_echec`, `mot_de_passe_change_le`. Sa date est celle de la clé de son
  nom, écrite à la création ou au renommage.
- `peripherique_usb` : `nom`, `numero_de_serie`, `numero_fiable`, `premiere_connexion`,
  `derniere_connexion`, `dernier_retrait`.
- `saisie_windows` : `genre`, `valeur`, `utilisateur`. Seule la dernière saisie d'une liste a une date.
- `reglage_windows` : `nom` et `valeur`.
- `programme_installe` : `nom`, `version`, `editeur`, `dossier`, `installe_le`, `commande`,
  `utilisateur`.
- `fichier_ouvert` : les champs du même type rendu par le moteur des documents.

Pour un démarrage ou un service, la date est celle de la clé, commune à toutes ses valeurs.

Le moteur des journaux web rend deux types. Un `visiteur_web`, sans date, porte `adresse`,
`requetes`, `refusees` (réponses 400 et plus), `premiere`, `derniere`, `logiciels` et `indices`, une
valeur par ligne avec son nombre. Une `requete_web` porte `origine`, `compte`, `methode`, `site`,
`adresse`, `statut`, `octets`, `page_precedente`, `logiciel`, `indices`, `journal` et `ligne`, sa place
dans ce journal. Son `type_date` vaut `requete`. Leurs `sources` donnent une ligne de
`bruts/requetes.txt`, où chaque requête lue est recopiée. Un `journal_web`, rendu par le moteur
disque, a les champs d'un `journal_windows` ; son archive est `bruts/journaux-web.zip`.

Le moteur des programmes rend quatre types, sans date. Tous portent `fichier`, son nom, et `sha256`.
Un `programme_examine` porte aussi `sha1`, `md5`, `octets`, `genre`, `entropie`, `regles` et
`capacites` (leurs nombres) et `limites`, et pour un programme Windows `architecture`,
`date_annoncee`, `imphash`, `pdb`, `signature`, `compresse` (sections au contenu désordonné),
`nom_d_origine`, `editeur_annonce` et `description_annoncee`. Une `regle_yara` porte `regle`,
`description`, `auteur`, `reference`, `source`, `licence`, `score`, `nombre` et `endroits`. Une
`capacite` porte `nom`, `domaine`, `techniques` (ATT&CK), `comportements` (MBC), `nombre` et
`endroits`. Un `texte_programme` porte `nature`, `texte` et `position`.

Une analyse rend au plus un million de constats, 1 Mo par ligne.

Le contenu d'une preuve est hostile : ces valeurs s'affichent toujours comme du texte.

Le moteur des documents rend ces types. Tous portent `fichier`, le chemin d'origine, `partition` et
`entree` s'il vient d'un disque, `efface` et `cliche_du`. `recupere` vaut vrai pour ce qui a été
retrouvé dans une zone libre d'une boîte ou d'une base.

- `courriel` : `boite`, `dossier`, `genre` (courriel, rendez-vous, contact, note…), `de`, `a`, `cc`,
  `cci`, `sujet`, `envoye_le`, `recu_le`, `identifiant`, `adresse_ip`, `logiciel`, `pieces`, `liens`,
  `texte`, `texte_coupe`. `type_date` vaut `envoi`, `reception` ou `rendez_vous`.
- `document` : `origine` (l'archive ou le courriel qui le contenait), `contenu` (son vrai genre),
  `extension_trompeuse`, `remarque`, `octets`, `sha256`, `texte`, `liens`, `courriel_sujet`,
  `courriel_de`, `courriel_date`, `chemin_origine` (avant la corbeille), et ce que le document dit
  de lui-même : auteurs, titre, dates, appareil, lieu.
- `message` : `application`, `sens`, `correspondant`, `texte`. `appel` : `application`, `sens`,
  `correspondant`, `nom`, `duree_s`, `repondu`. `contact` : `application`, `nom`, `coordonnees`.
- `fichier_ouvert` : `cible`, `source`, `support`, `volume`, `serie_du_volume`, `octets`,
  `cible_creee_le`, `cible_modifiee_le`, `programme`, `ordinateur`, `ouvertures`, `utilisateur`.
- `corbeille` : `chemin_origine`, `octets`, `contenu`. Sa date est celle de la mise à la corbeille.
- `fichier_en_ligne` : `service`, `action`, `nom`, `octets`, `md5`, `modifie_le`, `partage`, `compte`.
- `fichier_indexe` : un fichier vu par l'index de recherche de Windows.
- `execution_programme`, `visite_web` et `telechargement_web` : les champs du moteur disque.
