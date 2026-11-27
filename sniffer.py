#!/usr/bin/env python3
"""
CodeAlpha_BasicNetworkSniffer
Sniffeur réseau basique : capture, analyse et affiche les paquets
(IP source/destination, protocole, ports, payload).

Usage éducatif uniquement : à utiliser sur son propre réseau
ou avec une autorisation explicite.
"""

import argparse
import signal
import sys
from collections import Counter
from datetime import datetime

from scapy.all import DNS, ICMP, IP, IPv6, TCP, UDP, ARP, Raw, sniff, wrpcap

PROTOCOLES_IP = {1: "ICMP", 6: "TCP", 17: "UDP"}
PORTS_CONNUS = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    3306: "MySQL", 3389: "RDP",
}

statistiques = Counter()
paquets_captures = []
fichier_log = None
chemin_pcap = None


def ecrire(ligne: str) -> None:
    """Affiche la ligne à l'écran et l'écrit dans le fichier log si demandé."""
    print(ligne)
    if fichier_log:
        fichier_log.write(ligne + "\n")


def nom_service(port: int) -> str:
    return PORTS_CONNUS.get(port, "")


def formater_payload(donnees: bytes, taille_max: int) -> str:
    """Retourne le payload en ASCII lisible (les octets non imprimables deviennent '.')."""
    extrait = donnees[:taille_max]
    return "".join(chr(o) if 32 <= o < 127 else "." for o in extrait)


def traiter_paquet(paquet, taille_payload: int, afficher_payload: bool) -> None:
    heure = datetime.now().strftime("%H:%M:%S")

    # --- Paquets ARP (couche 2) ---
    if ARP in paquet:
        arp = paquet[ARP]
        statistiques["ARP"] += 1
        ecrire(f"\n[{heure}] ARP | {arp.psrc} ({arp.hwsrc}) demande/répond pour {arp.pdst}")
        paquets_captures.append(paquet)
        return

    # --- Paquets IP (IPv4 ou IPv6) ---
    if IP in paquet:
        couche_ip = paquet[IP]
        proto = PROTOCOLES_IP.get(couche_ip.proto, f"Autre({couche_ip.proto})")
    elif IPv6 in paquet:
        couche_ip = paquet[IPv6]
        proto = "IPv6"
    else:
        return

    statistiques[proto] += 1
    paquets_captures.append(paquet)

    ecrire(
        f"\n[{heure}] {couche_ip.src} -> {couche_ip.dst} "
        f"| Protocole : {proto} | Taille : {len(paquet)} octets"
    )

    if TCP in paquet:
        tcp = paquet[TCP]
        service = nom_service(tcp.dport) or nom_service(tcp.sport)
        etiquette = f" ({service})" if service else ""
        ecrire(f"   TCP  : port {tcp.sport} -> {tcp.dport}{etiquette} | Flags : {tcp.flags}")
    elif UDP in paquet:
        udp = paquet[UDP]
        service = nom_service(udp.dport) or nom_service(udp.sport)
        etiquette = f" ({service})" if service else ""
        ecrire(f"   UDP  : port {udp.sport} -> {udp.dport}{etiquette}")
        if DNS in paquet and paquet[DNS].qd is not None:
            requete = paquet[DNS].qd.qname.decode(errors="ignore")
            ecrire(f"   DNS  : requête pour {requete}")
            statistiques["DNS"] += 1
    elif ICMP in paquet:
        ecrire(f"   ICMP : type {paquet[ICMP].type}, code {paquet[ICMP].code}")

    if afficher_payload and Raw in paquet:
        donnees = bytes(paquet[Raw].load)
        ecrire(f"   Payload ({min(len(donnees), taille_payload)}/{len(donnees)} octets) : "
               f"{formater_payload(donnees, taille_payload)}")


def afficher_resume(*_args) -> None:
    ecrire("\n========== RÉSUMÉ DE LA CAPTURE ==========")
    total = sum(v for k, v in statistiques.items() if k != "DNS")
    ecrire(f"Total de paquets analysés : {total}")
    for proto, nombre in statistiques.most_common():
        ecrire(f"  {proto:<10} : {nombre}")
    if chemin_pcap and paquets_captures:
        wrpcap(chemin_pcap, paquets_captures)
        ecrire(f"Paquets sauvegardés dans {chemin_pcap} (ouvrable avec Wireshark)")
    if fichier_log:
        fichier_log.close()
    sys.exit(0)


def main() -> None:
    global fichier_log, chemin_pcap

    parseur = argparse.ArgumentParser(description="Basic Network Sniffer (CodeAlpha)")
    parseur.add_argument("-i", "--interface", help="Interface réseau (ex : eth0, Wi-Fi)")
    parseur.add_argument("-c", "--count", type=int, default=0,
                         help="Nombre de paquets à capturer (0 = illimité)")
    parseur.add_argument("-f", "--filtre", default="",
                         help="Filtre BPF (ex : 'tcp port 80', 'udp', 'icmp')")
    parseur.add_argument("-p", "--payload", action="store_true",
                         help="Afficher le début du payload")
    parseur.add_argument("--taille-payload", type=int, default=80,
                         help="Nombre d'octets de payload à afficher (défaut : 80)")
    parseur.add_argument("-o", "--log", help="Enregistrer l'affichage dans un fichier texte")
    parseur.add_argument("-w", "--pcap", help="Sauvegarder les paquets au format .pcap (Wireshark)")
    args = parseur.parse_args()

    chemin_pcap = args.pcap
    if args.log:
        fichier_log = open(args.log, "w", encoding="utf-8")

    signal.signal(signal.SIGINT, afficher_resume)

    ecrire("Capture en cours... (Ctrl+C pour arrêter)")
    if args.filtre:
        ecrire(f"Filtre actif : {args.filtre}")

    try:
        sniff(
            iface=args.interface,
            filter=args.filtre or None,
            prn=lambda p: traiter_paquet(p, args.taille_payload, args.payload),
            count=args.count,
            store=False,
        )
    except PermissionError:
        print("Erreur : lance le script avec sudo (Linux/macOS) ou en Administrateur (Windows).")
        sys.exit(1)

    # Fin normale (quand --count est atteint)
    afficher_resume()


if __name__ == "__main__":
    main()
