# Phase 3, première partie : réseau

**But** : analyser une capture réseau (`.pcap`, `.pcapng`) depuis l'interface, hors ligne, avec les
mêmes résultats que Zeek et Suricata lancés seuls.

Les images disque suivent. Elles attendent le SSD de 1 To, préalable fixé par le dossier.

## Lots

| Lot | Contenu | Preuve attendue |
| --- | --- | --- |
| 1 | Moteur Zeek : connexions, noms demandés, échanges web, certificats, fichiers | Aucune ligne des journaux de Zeek manquante ou en trop |
| 2 | Moteur Suricata : alertes, avec la règle, son auteur et sa version | Alertes identiques à celles de Suricata lancé seul |
| 3 | Interface : onglet et chronologie, captures publiques, affaire test sans Internet | Parcours complet dans la CI |

## Choix

- Un conteneur par outil, sans réseau, avec l'échange par dossiers de la
  [phase 2](2026-12-22-phase-2.md). Zeek et Suricata lisent un fichier : ils n'écoutent aucune carte.
- Versions fixées : Zeek 9.0.2 et Suricata 8.0.9, à partir des images de leurs projets.
- Les règles de Suricata entrent dans l'image à la construction, avec leur date et leur empreinte
  dans le manifeste. Une analyse refaite plus tard dit donc quelles règles ont servi.
- Les fichiers transportés sont décrits (nom, type, empreinte), pas extraits. L'extraction sort du
  code hostile de la capture : elle attend la partie malware.

## Vérifié avant de coder

- Les règles Emerging Threats Open sont sous licence BSD, d'après leurs auteurs. Leur site doit être
  joignable à la construction de l'image. Il l'est depuis la CI : 51 952 règles le 2026-12-22.
- L'image de Zeek contient Python 3.13. Celle de Suricata reçoit un Python autonome.
- Captures d'essai : celles du projet Zeek (licence BSD), fixées par numéro de commit et empreinte.
  Celle de l'injection SQL servira au parcours complet.
- Zeek s'arrête sur un `.pcap` coupé et perd les connexions ouvertes. Il ne signale rien pour un
  `.pcapng` coupé. Le moteur contrôle donc la capture avant de la lui donner.
