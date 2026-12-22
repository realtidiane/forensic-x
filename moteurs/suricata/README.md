# Moteur réseau : Suricata

Lance Suricata 8.0.9 sur une capture réseau et rend ses alertes au
[format commun](../../docs/format-analyses.md), avec les règles
[Emerging Threats Open](https://rules.emergingthreats.net/open/) (licence BSD).

**Entrée** : une capture `.pcap` ou `.pcapng`.

## Ce que l'analyste doit savoir

- Une alerte est un indice, pas une preuve. Une règle peut se tromper.
- Aucune alerte ne prouve pas l'absence d'attaque : un échange chiffré ou une attaque récente peut
  passer inaperçu.
- `paquet` est le numéro du paquet dans la capture, pour le retrouver dans Wireshark.
- La gravité vient de la priorité de la règle : 1 est « élevée », 2 « moyenne », 3 et 4 « faible ».
- Les adresses privées (10/8, 172.16/12, 192.168/16) sont le réseau protégé. Une attaque vers une
  machine à adresse publique peut donc échapper à certaines règles.
- Les règles datent de la construction de l'image. Le message de l'analyse donne leur date, et le
  manifeste leur empreinte. Pour les renouveler : `docker compose build --no-cache moteur-suricata`.

## Essais

    uv run pytest
    tests/essai.sh        # avec Docker : compare à Suricata lancé seul
