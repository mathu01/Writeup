---
notion-id: 3506d9cb-8f14-80ac-8829-d63e0d7b6197
---
### Énoncé

Votre SOC a détecté une intrusion réussie sur un serveur d’administration. Celle-ci a été effectuée depuis l’extérieur avec le mot de passe de l’administrateur, néanmoins celui-ci était absent au moment des faits. On suspecte la compromission préalable de son mot de passe, mais il n’existe pas de traces sur les sondes.

Les analystes N1 ont cependant isolé la veille un trafic ICMP suspect. Le critère d’alerte est la longueur et la forme de la charge, incohérente avec Linux.

L’équipe CSIRT déployée sur place a réussi à récupérer un binaire suspect, dont le nom semble lié directement à la détection du SOC.

Retrouvez la donnée exfiltrée !

**sha256sum** : c5d9abda3504725a90fed54c27fc4ccea8510315dbc1daac7934f0e5841986e3

[[ch50.zip]]

# Reconnaître le type du paquet

Les vecteurs d'exfiltration ICMP classiques sont, dans l'ordre à vérifier :

1. **Payload** — données cachées dans le contenu du ping
2. **Champs header** — ID, séquence, TTL, ToS encodent des données
3. **Timing** — les intervalles ou la parité du temps encodent des bits
4. **Taille** — la longueur du paquet encode un caractère

# Profiler le trafic ICMP

```bash
# Combien de paquets ICMP ?
tshark -r capture.pcapng -Y "icmp" | wc -l
```

![](images/image-14.png)

```bash
# Quelles IPs communiquent ?
tshark -r capture.pcapng -Y "icmp" -T fields -e ip.src -e ip.dst | sort -u
```

![](images/image-15.png)

```bash
# Quels types ICMP ? (8=request, 0=reply)
tshark -r capture.pcapng -Y "icmp" -T fields -e icmp.type | sort | uniq -c
```

![](images/image-16.png)

```bash
# Taille des payloads (Linux normal = 48 bytes, Windows = 32 bytes)
tshark -r capture.pcapng -Y "icmp.type==8" -T fields -e frame.len | sort | uniq -c
```

![](images/image-17.png)

NB: **Ce qu’on cherches :** taille anormale, nombre de paquets excessif, IPs inattendues.

# Éliminer les vecteurs un par un

## Examiner le payload

```bash
# Extraire les payloads en hex
tshark -r capture.pcapng -Y "icmp.type==8" -T fields -e data.data | head -20
```

![](images/image-18.png)

## Examiner les champs header IP et ICMP

```python
import dpkt

with open('capture.pcapng', 'rb') as f:
    for ts, buf in dpkt.pcapng.Reader(f):
        eth = dpkt.ethernet.Ethernet(buf)

        # Vérifier que c'est bien de l'IP
        if not isinstance(eth.data, dpkt.ip.IP):
            continue

        ip = eth.data

        # Vérifier ICMP
        if ip.p != 1:
            continue

        # Vérifier que c'est bien un paquet ICMP
        if not isinstance(ip.data, dpkt.icmp.ICMP):
            continue

        icmp = ip.data

        # ICMP Echo Request (type 8)
        if icmp.type == 8:
            print(f"IP.id={ip.id} IP.ttl={ip.ttl} IP.tos={ip.tos}")

            raw = bytes(icmp)
            icmp_id  = int.from_bytes(raw[4:6], 'big')
            icmp_seq = int.from_bytes(raw[6:8], 'big')

            print(f"ICMP.id={icmp_id} ICMP.seq={icmp_seq}")
```