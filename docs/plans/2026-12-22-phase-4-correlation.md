# Phase 4 : corrélation entre preuves

But, d'après le dossier : rapprocher les constats de preuves différentes, expliquer chaque
rapprochement, et laisser l'analyste le confirmer ou le rejeter.

## Fonctionnement

1. **Éléments.** Après une analyse, le noyau relève dans ses constats ce qui peut se retrouver
   ailleurs : adresse IP, domaine, programme, empreinte de fichier, compte, machine.
2. **Liens.** Un élément présent dans deux preuves au moins devient un lien proposé s'il a aussi un
   point d'appui : une alerte grave, un téléchargement, une connexion vers Internet, etc. Les autres
   restent consultables comme « éléments communs ». Deux outils sur la même preuve ne se confirment
   pas : ils lisent les mêmes octets.
3. **Explication.** Un lien montre sa règle, ses points d'appui, les éléments contraires et les
   constats de chaque preuve. Il n'a pas de note : les liens sont rangés par nombre de points d'appui.
4. **Avis.** L'analyste confirme ou rejette, avec un motif. L'avis n'existe que dans le journal.
   Il garde l'empreinte du lien : si de nouvelles analyses le changent, l'écran le dit.
5. **Chronologie de l'incident.** La chronologie peut se limiter aux constats des liens confirmés.

## Critères de réussite

- Sur le cas public 001 de DFIR Madness, les liens de l'attaque sont retrouvés : l'adresse d'où elle
  vient, le programme pirate, son serveur, son empreinte.
- Chaque lien est expliqué.
- Les faux liens sont comptés, et le nombre est écrit dans la documentation.
- Un lien confirmé, puis rejeté, laisse deux entrées au journal.

## Mesure sur le cas public 001 de DFIR Madness

Deux mémoires, un disque avec ses journaux et une capture réseau : 375 000 constats, 264 éléments
communs, 15 liens proposés.

- **8 tiennent à l'attaque** : l'adresse d'où elle vient (194.61.24.102), le serveur du pirate
  (203.78.103.109), son programme (`coreupdater.exe`), l'empreinte de ce programme, `spoolsv.exe` où
  il s'est injecté, le compte `administrator` et les adresses des deux machines touchées.
- **6 sont de faux liens** : des programmes de Windows (`lsass.exe`, `dns.exe`…) cités par une règle de
  Hayabusa qui juge suspect tout service rangé dans `System32`.
- **1 reste incertain** : `powershell.exe`, dont la mémoire du poste contient un programme injecté.

Avant réglage, 38 liens étaient proposés. Deux règles ont écarté les autres : un disque et ses propres
journaux ne se confirment pas, et joindre un site par son nom est banal. En contrepartie, un serveur
pirate joint par son nom, sans alerte ni bizarrerie, n'est pas proposé : il reste dans les éléments
communs. Un seul cas ne dit pas ce que vaudront ces règles ailleurs, et elles ont été réglées sur lui.

### Mesure du 2026-12-23 : cause commune, second cas

Les 6 faux liens venaient d'une seule règle de Hayabusa, qui juge suspect tout service rangé dans
`System32` le jour de l'installation. Depuis, une alerte seule ne relie plus des preuves à plus d'un
jour l'une de l'autre. Sur le cas 001, 15 liens deviennent 10 : les 8 de l'attaque, 1 faux
(`lsass.exe`), 1 incertain (`powershell.exe`).

La règle a été figée, puis essayée sans retouche sur un second cas public : « Web Server Case »
d'Ali Hadi, un serveur web piraté (disque, mémoire, journaux ; 107 751 constats). 170 éléments sont
communs, **aucun n'est proposé**, avec l'ancienne règle comme avec la nouvelle. Comparé à une
solution publiée :

- aucun faux lien ;
- aucun lien manqué parmi les constats : les comptes `user1` et `hacker`, `phpshell.php` et
  `webshells.zip` sont trouvés, mais sur le disque seulement ;
- l'adresse du pirate, elle, n'est dans aucun constat. Elle est dans les journaux du serveur web
  Apache, que la plateforme ne lit pas.

Ce second cas ne dit donc pas si les règles retrouvent une attaque, ni si la nouvelle est meilleure :
seul le cas 001 le montre. Lire les journaux des serveurs web est le prochain manque à combler.

## Hors de ce lot

Rapprocher deux affaires, noter les liens, interroger un service extérieur sur une adresse.
