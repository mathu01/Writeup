---
notion-id: 36b6d9cb-8f14-804c-bdf8-e1365e4cf269
---
`Baby` is an easy difficulty Windows machine that features `LDAP` enumeration, password spraying and exposed credentials. For privilege escalation, the `SeBackupPrivilege` is exploited to extract registry hives and the `NTDS.dit` file. A `Pass-the-Hash` attack can be performed using the uncovered domain hashes ultimately achieving `Administrator` access.

### nmap 

```powershell
NSE: Script scanning 10.129.234.71.
Initiating NSE at 15:16
Completed NSE at 15:17, 40.06s elapsed
Initiating NSE at 15:17
Completed NSE at 15:17, 4.69s elapsed
Initiating NSE at 15:17
Completed NSE at 15:17, 0.00s elapsed
Nmap scan report for 10.129.234.71
Host is up (0.15s latency).
Not shown: 65514 filtered tcp ports (no-response)
PORT      STATE SERVICE       VERSION
53/tcp    open  domain        Simple DNS Plus
88/tcp    open  kerberos-sec  Microsoft Windows Kerberos (server time: 2026-05-25 14:16:07Z)
135/tcp   open  msrpc         Microsoft Windows RPC
139/tcp   open  netbios-ssn   Microsoft Windows netbios-ssn
389/tcp   open  ldap          Microsoft Windows Active Directory LDAP (Domain: baby.vl0., Site: Default-First-Site-Name)
445/tcp   open  microsoft-ds?
464/tcp   open  kpasswd5?
593/tcp   open  ncacn_http    Microsoft Windows RPC over HTTP 1.0
636/tcp   open  tcpwrapped
3268/tcp  open  ldap          Microsoft Windows Active Directory LDAP (Domain: baby.vl0., Site: Default-First-Site-Name)
3269/tcp  open  tcpwrapped
3389/tcp  open  ms-wbt-server Microsoft Terminal Services
| ssl-cert: Subject: commonName=BabyDC.baby.vl
| Issuer: commonName=BabyDC.baby.vl
| Public Key type: rsa
| Public Key bits: 2048
| Signature Algorithm: sha256WithRSAEncryption
| Not valid before: 2026-05-24T14:10:32
| Not valid after:  2026-11-23T14:10:32
| MD5:   28d82554e8d4aadf7c236ea99510b93a
|_SHA-1: afda142576762c5fbe0e26556ed33f888b69ea87
| rdp-ntlm-info: 
|   Target_Name: BABY
|   NetBIOS_Domain_Name: BABY
|   NetBIOS_Computer_Name: BABYDC
|   DNS_Domain_Name: baby.vl
|   DNS_Computer_Name: BabyDC.baby.vl
|   DNS_Tree_Name: baby.vl
|   Product_Version: 10.0.20348
|_  System_Time: 2026-05-25T14:16:59+00:00
|_ssl-date: 2026-05-25T14:17:38+00:00; +2s from scanner time.
5985/tcp  open  http          Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)
|_http-server-header: Microsoft-HTTPAPI/2.0
|_http-title: Not Found
9389/tcp  open  mc-nmf        .NET Message Framing
49664/tcp open  msrpc         Microsoft Windows RPC
49668/tcp open  msrpc         Microsoft Windows RPC
53200/tcp open  msrpc         Microsoft Windows RPC
53216/tcp open  msrpc         Microsoft Windows RPC
64573/tcp open  ncacn_http    Microsoft Windows RPC over HTTP 1.0
64574/tcp open  msrpc         Microsoft Windows RPC
64582/tcp open  msrpc         Microsoft Windows RPC
Service Info: Host: BABYDC; OS: Windows; CPE: cpe:/o:microsoft:windows

Host script results:
|_clock-skew: mean: 1s, deviation: 0s, median: 1s
| smb2-security-mode: 
|   311: 
|_    Message signing enabled and required
| smb2-time: 
|   date: 2026-05-25T14:17:02
|_  start_date: N/A

NSE: Script Post-scanning.
Initiating NSE at 15:17
Completed NSE at 15:17, 0.00s elapsed
Initiating NSE at 15:17
Completed NSE at 15:17, 0.00s elapsed
Initiating NSE at 15:17
Completed NSE at 15:17, 0.00s elapsed
Read data files from: /usr/bin/../share/nmap
Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 233.36 seconds
           Raw packets sent: 131137 (5.770MB) | Rcvd: 109 (4.796KB)

```

Domain:baby.vl

DC:BabyDC.baby.vl

- Compte guest désactivé pour les partage anonymes

![](images/image-81.png)

- Alors on fait une fait une énuméraration ldapsearch pour une liaison LDAP anonyme (le contrôleur de domaine a probablement un serveur LDAP ouvert): Filter tous les groupe sans exception . Port 389 et 3268 ouverts. 

```powershell
ldapsearch -x -H ldap://$target -b "DC=baby,DC=vl" "*" "(description=*)" > ldapseach.txt 
```

Tous  users sont récupérer dans un fichier texte

- En explorant lefichier ldapseach.txt on tombe sur la description d’un user dans lequel figure le mot de passe par defaut

![](images/image-82.png)

- l’user Teresa.Bell possède un mot de passe par défaut qui est BabyStart123!
- On récupère les users puis procéder à un srayping pour voir les users qui utilisene encore ce mot de passe

```powershell
ldapsearch -x -H ldap://$target -b "DC=baby,DC=vl" "(objectClass=user)" sAMAccountName | grep sAMAccountName | awk '{print $2}' > users.txt
```

![](images/image-83.png)

Caroline.Robinson est donc l’user qui possède encore ce mot de passe

- Lister les partages

![](images/image-84.png)

- Son mot de passe doit changer

```powershell
changepasswd.py 'baby.vl/Caroline.Robinson:BabyStart123!'@$target -newpass 'Pwn3d!2024'
```

![](images/image-85.png)

- Mot de passe changé en Pwn3d!2024
- On liste à présent les partages avec les nouvels indentifiants

![](images/image-86.png)

- Connection via evil-winrm

![](images/image-87.png)

- Enumération des privilège

![](images/image-88.png)

- On a donc le privilège Sebackup
- Copie ldes ruches SAM et système de HKLM

![](images/image-89.png)

![](images/image-90.png)

- Obtenir les hashs

![](images/image-91.png)

- Connexion avec le hash de l’admin échoué. il manque le fichier ntds.dit qui est is the central database file for Microsoft's Active Directory. It acts as the "brain" of a Windows corporate network, securely storing all critical domain information, including user accounts, computer objects, group memberships, and heavily encrypted password
- Alors cherchons le fichier ntds.dit
- Collecte des info via bloodhound pour voir le chemin le plus cours pour avoir ce fichier

![](images/image-92.png)

- Rien ne marche ici alors passons autrement

### Explorons les source publiqes pour l’exploitation de la vulnérabilité ( https://github.com/k4sth4/SeBackupPrivilege )

- download et upload les paylaod sur la cible 

![](images/image-93.png)

- Créez un fichier paylaod pour rassembler les données sur un disque temporaire. 
- Copier le fichier ntds.dit (This file is stored on the domain controllers) depuis ce disque

![](images/Screenshot_2026-05-25_191156.png)

- download les différents fichiers pour l’extraction

![](images/Screenshot_2026-05-25_191232.png)

- Une fois les fichiers obtenus, passez les au secretdump pour l’exfiltration des hash NTLM

![](images/Screenshot_2026-05-25_191539.png)

- Et voilà nous avons le hash de l’administrateur et donc nous pouvons connecter à la session via evil-winrm

![](images/Screenshot_2026-05-25_191844.png)

- Et voilà nous avons routé la machine

![](images/image-94.png)