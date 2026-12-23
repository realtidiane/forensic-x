# Phase 6 : programmes suspects et changement de serveur

**But**, d'après le dossier validé : examiner un programme sans jamais le lancer, et pouvoir passer à
un serveur physique. Critère : « Aucun échantillon exécuté ; migration sans perte et empreintes
identiques. »

## Ce qui est livré

- Moteur `moteurs/programme`, isolé et sans réseau : identité, règles YARA, capacités (capa), textes
  utiles et textes cachés (FLOSS). Un fichier déposé seul ou jusqu'à 20 dans une archive.
- Extraction d'un fichier choisi dans la liste d'un disque : il devient une preuve reliée au disque,
  puis s'examine. La demande et le chemin du fichier sont au journal.
- Changement de serveur : `sauvegarde.py creer --migration` arrête l'ancien serveur et relève
  l'empreinte de chaque table et de chaque résultat ; `restaurer` les compare sur le nouveau.
- Interface, liens, phrases du rapport.

## Mesures

**Programmes d'exercice.** Huit fichiers du livre *Practical Malware Analysis*, publiés par Mandiant
avec les essais de capa. Faits attendus fixés avant, d'après le livre. Les règles de capa citent ces
fichiers comme exemples : cette mesure montre que la chaîne marche, pas qu'elle se généralise.

| Fichier | Fait attendu | Trouvé |
|---|---|---|
| 01-01.dll | Connexion à 127.26.152.13, mutex, lancement d'un programme | Oui, les trois |
| 01-02.exe | Compressé par UPX : étude incomplète à signaler | Oui, par capa. Notre propre signalement l'avait manqué : corrigé |
| 03-03.exe | Remplace le contenu d'un autre processus | Oui, avec `\svchost.exe` déchiffré par FLOSS |
| 03-03.exe | Enregistre les touches dans `practicalmalwareanalysis.log` | **Non** : ce code est chiffré dans une ressource. « Contient un programme » est signalé |
| 06-03.exe | Adresse `…/cc.htm`, clé `Run`, `C:\Temp\cc.exe` | Oui, les trois |
| 11-01.exe | S'installe par `GinaDLL` | Oui |
| 12-01.exe | Injecte une bibliothèque dans un autre processus | Oui |
| 14-01.exe | Interroge un serveur web, adresse construite | Oui |
| 17-02.dll | Cherche à savoir s'il est dans une machine virtuelle | Oui, parmi 91 capacités |

Aucune règle YARA ne reconnaît ces huit programmes : elles visent des familles connues, pas des
exercices. Durée : 4 minutes pour les huit, dont 2 pour le dernier.

**Second cas**, le disque du « Web Server Case » d'Ali Hadi. Sept fichiers choisis, extraits par le
nouveau moteur, puis examinés.

| Fichier | Attendu | Trouvé |
|---|---|---|
| `c99.php` | Porte dérobée connue | **Rien** avec les 5 088 règles d'abord choisies. Six règles avec le jeu étendu, adopté depuis |
| `webshell.php`, `phpshell.php` | Portes dérobées d'une ligne | Oui |
| `webshells.zip` | Archive de portes dérobées | Oui |
| `phpshell2.php` | Porte dérobée | **Aucune règle**, mais l'adresse de l'attaquant, 192.168.56.102, est relevée dans ses textes |
| `c99 (2).php`, effacé | Copie de `c99.php` | **Autre contenu** : un journal de Windows occupe sa place, avec la bonne taille. L'avertissement affiché est justifié |
| `shell.php` de PEAR | Fichier honnête | Rien, comme il faut |

Le jeu étendu a été adopté après avoir vu cet oubli : ce cas n'est donc plus un essai à l'aveugle pour
les règles YARA.

**Fausses alertes** des 10 867 règles, sur 3 896 fichiers : les programmes de 14 paquets Python pour
Windows, WordPress 6.8, phpMyAdmin 5.2.1 et DVWA. Quatre alertes, toutes sur des exercices de DVWA
écrits exprès pour être vulnérables. Le signalement « compressé » ne se déclenche sur aucun des 354 programmes
Windows de ce lot.

## Limites

- Un programme chiffré ou compressé ne montre presque rien. Le lancer serait la seule suite : hors du
  dossier, jamais dans cette machine.
- Aucun document piégé (Word, PDF) ni programme Linux ou .NET n'a été mesuré.
- La signature d'un programme est vue, pas vérifiée.
- Le changement de serveur est essayé entre deux installations successives sur la même machine, avec
  des données fictives, pas encore vers un vrai serveur physique.

Sources : Michael Sikorski et Andrew Honig, *Practical Malware Analysis*, fichiers de
`mandiant/capa-testfiles` ; Ali Hadi, « Web Server Case » (archive.org). Aucun de ces fichiers n'est
dans le dépôt, et aucun n'a été lancé.
