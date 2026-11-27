# CodeAlpha_BasicNetworkSniffer

Sniffeur réseau basique en Python (scapy), réalisé dans le cadre du stage en cybersécurité **CodeAlpha** (Tâche 1).

## Objectifs
- Capturer le trafic réseau en temps réel
- Analyser la structure des paquets
- Comprendre le trajet des données et le rôle des protocoles (ARP, IP, TCP, UDP, ICMP, DNS)

## Fonctionnalités
- Affichage : IP source/destination, protocole, taille, ports et service (HTTP, DNS, SSH…)
- Détection des requêtes DNS
- Affichage du payload (option `-p`)
- Filtres BPF (`-f "tcp port 80"`)
- Journal texte (`-o`) et export `.pcap` pour Wireshark (`-w`)
- Résumé statistique à l'arrêt (Ctrl+C)

## Installation
```bash
git clone https://github.com/leaderrodolphe03-sudo/CodeAlpha_BasicNetworkSniffer.git
cd CodeAlpha_BasicNetworkSniffer
pip install -r requirements.txt
```
- **Windows** : installer [Npcap](https://npcap.com) et lancer le terminal en Administrateur.
- **Linux/macOS** : lancer avec `sudo`.

## Utilisation
```bash
sudo python3 sniffer.py                       # capture simple
sudo python3 sniffer.py -p                    # avec payload
sudo python3 sniffer.py -f "udp port 53"      # seulement le DNS
sudo python3 sniffer.py -c 50 -w capture.pcap # 50 paquets exportés
sudo python3 sniffer.py -i eth0 -o log.txt    # interface choisie + journal
```

## Exemple de sortie
```
[08:13:53] 192.168.1.5 -> 93.184.216.34 | Protocole : TCP | Taille : 79 octets
   TCP  : port 51000 -> 80 (HTTP) | Flags : S
   Payload (25/25 octets) : GET / HTTP/1.1..Host: x..
```

## Structure d'un paquet (ce qu'on analyse)
| Couche | Contenu | Information extraite |
|---|---|---|
| Ethernet (2) | adresses MAC | machine voisine |
| IP (3) | IP source/destination, protocole | qui parle à qui |
| TCP/UDP (4) | ports, flags | quel service, état de la connexion |
| Application (7) | payload | HTTP, DNS… (lisible seulement si non chiffré) |

Le trafic HTTPS est chiffré : on voit les IP et les ports, mais pas le contenu. C'est pourquoi le payload HTTP en clair est un risque.

## Avertissement
Outil à but **éducatif**. Ne capturer que sur son propre réseau ou avec une autorisation écrite.

## Auteur
Rodolphe — stage cybersécurité CodeAlpha
