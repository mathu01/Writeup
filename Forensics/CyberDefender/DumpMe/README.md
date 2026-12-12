
> [!NOTE] Scénario
> Un analyste SOC a effectué un dump mémoire d'une machine infectée par un malware Meterpreter. En tant qu'expert en criminalistique numérique, votre rôle consiste à analyser ce dump, à extraire les indicateurs de compromission (IOC) disponibles et à répondre aux questions posées.

## 1- What is the SHA1 hash of Triage-Memory.mem (memory dump)?
Avant toute manipulation, il est cruciale de calculer le hash du fichier à analyser. Cela permet de prouver son intégrité lors des procédure judiciaire. 
Pour ce fait, nous avons utiliser le cmd :

```
Get-FileHash  .\Triage-Memory.mem -Algoritm SHA1
```
![](images/DumpMe-2026-08-27.png)

La réponse à cette question est donc: C95E8CC8C946F95A109EA8E47A6800DE10A27ABD
## 2- What volatility profile is the most appropriate for this machine?
Pour continuer, nous devons trouver le profile avec lequel nous devons travailler avec le plugion windows.info
```
 vol -f .\Triage-Memory.mem windows.info
```
![](images/DumpMe-2026-08-27-1.png)
Comme on peut le constater sur la sortie, la réponse est donc : win7sp1x64
- NTBBuildLab donne l'OS
## 3- What was the process ID of notepad.exe?
Pour répondre à cette question, nous allons utiliser le plugin windows.psscan.PsScan
```
 vol -f .\Triage-Memory.mem windows.psscan.PsScan
```
![](images/DumpMe-2026-08-27-2.png)
![](images/DumpMe-2026-08-27-3.png)
La réponse est donc 3032
## 4- Name the child process of wscript.exe
Sur la figure ci dessus, le PID de ce processus est 5116 et le processus qui l'a déclenché (PPID) est le 3952. Il revient donc à trouver un processus dont le PPID est le 5116. En analysant le schéma, il s'agit donc de UWkpjFjDzM.exe dont le PID est le 3496. Et comme on peut le constater, il s'agit d'un processus malveillant. 
On peut mieux visualiser avec le plugin windows.pstree
![](images/DumpMe-2026-08-27-4.png)
On peut donc voir que hfs une fois démarré, lance le wscript qui à son tour lance UWkpjFjDzM.exe
## 5- What was the IP address of the machine at the time the RAM dump was created?
Nous allons donc utiliser le plugin netscan
```
vol -f .\Triage-Memory.mem windows.netscan
```
![](images/DumpMe-2026-08-27-5.png)
Comme nous pouvons le constater sans la colonne localAddr, l'ip est donc le 10.0.0.101

## 6- Based on the answer regarding the infected PID, can you determine the IP of the attacker?
Dans la question 4, nous avons identifié le processus infecté dont le PID est le 3496, l'objectif sera de corréler la sortie de netscan pour trouver l'entré qui possède le PID 3496.
![](images/DumpMe-2026-08-27-6.png)
La réponse est donc 10.0.0.106. 

## 7- How many processes are associated with VCRUNTIME140.dll?
Pour ce fait , nous allons lister les DLL chargées par tous les processus (`windows.dlllist`) en filtrant uniquement les partie comportant VCRUNTIME140.dll
```
vol -f .\Triage-Memory.mem windows.dlllist | Select-String "VCRUNTIME140.dll"
```
![](images/DumpMe-2026-08-27-7.png)
Comme on peut le voir, la réponse est donc 5. 
Cela nous a permis de vite identifier les processus qui ont chargé ce DLL. 

## 8- After dumping the infected process, what is its md5 hash?
Nous allons extraire le contenue du processus et calculer son hash md5 avec le plugin 

Avant de continuer, nous pouvons exclure le dossier de travail d'analyse de defender pour nous permettre de hasher le fichier une fois extrait
```
Add-MpPreference -ExclusionPath "H:\Challenge\65-DumpMe\temp_extract_dir"
#Pour vérifier
Get-MpPreference | Select-Object -ExpandProperty ExclusionPath
#pour supprimer
Remove-MpPreference -ExclusionPath "H:\Challenge\65-DumpMe\temp_extract_dir"
```
Et maintenant nous pouvons extraire le fichier avec 
```
 vol -f Triage-Memory.mem windows.dumpfiles --pid 3496
```

![](images/DumpMe-2026-08-28.png)

Cela extrait un fichier dans le dossier dump. On calcule son hash MD5, ce qui donne
![](images/DumpMe-2026-08-28-1.png)
Nous pouvons téléverser ce hash sur virusTotal pour plus d'info. 
## 9- What is the LM hash of Bob's account?
POur ce fait nous allons extraire les hash en mémoire avec le plugins windows.hashdump
![](images/DumpMe-2026-08-28-2.png)
Comme on peut le voir, la première valeur consiste le hash LM et la deuxième est le hash du password. 
## 10- What memory protection constants does the VAD node at 0xfffffa800577ba10 have?
Ici le but c'est d'analyse les VAD (Virtual Address Descriptors) du dump mémoire pour afficher les régions de mémoire virtuelle de chaque processus (0xfffffa800577ba10 dans notre cas ici) et leurs protections
```
 vol -f Triage-Memory.mem windows.vadinfo | grep "0xfffffa800577ba10"
```
![](images/DumpMe-2026-08-28-3.png)
On peut donc voir la région mémoire associé à ce processus peut être lue, mais pas modifiée ni exécutée 
## 11- What memory protection did the VAD starting at 0x00000000033c0000 and ending at 0x00000000033dffff have?
![](images/DumpMe-2026-08-28-4.png)
**la protection mémoire du VAD permet de savoir ce qu’un processus peut faire dans une zone mémoire — la lire, l’écrire ou l’exécuter — et donc d’identifier des régions inhabituelles pouvant indiquer une injection de code ou un malware**.

## 12- There was a VBS script that ran on the machine. What is the name of the script?
![](images/DumpMe-2026-08-28-5.png)

## 13- An application was run at 2019-03-07 23:06:58 UTC. What is the name of the program? (Include extension)
Pour ce fait nous allons utiliser le plugins Shimcachemem
Cela contient des horodatage des processus exécuter
```
 vol -f Triage-Memory.mem  windows.shimcachemem | grep "2019-03-07"
```
![](images/DumpMe-2026-08-28-6.png)
Il s'agit donc de Skype.exe
## 14- What was written in notepad.exe at the time when the memory dump was captured?
Volatility vous permet de libérer l'espace mémoire de n'importe quel processus, y compris le Bloc-notes.
Dans la question 3, le PID de notepad.exe est 3032
```
vol -f Triage-Memory.mem  windows.memmap --pid 3032 --dump
```
Cela extrait tout ce qui est chargé dans l'espace mémoire du processus dans un fichier dans le répertoire courant. 
On cherche les chaine de caractère avec strings

```
 strings -e l pid.3032.dmp | grep "flag<"
```
![](images/DumpMe-2026-08-28-7.png)
Et voilà 
## 15- What is the short name of the file at file record 59045?
Nous allons scanner & analyser les entrées MFT potentielles avec le plugins windows.mftscan.MFTScan
```
 vol -f Triage-Memory.mem windows.mftscan.MFTScan > mft.txt
```
si des entrées MFT résidentes se trouvaient encore en RAM au moment du dump, ça permet de reconstituer une trace de fichiers créés/modifiés/supprimés.
En pacourant le fichier et en cherchant le numéro 
![](images/DumpMe-2026-08-28-8.png)
on peut donc voir le nom du fichier qui est EMPLOY~1.XLS
## 16- This box was exploited and is running meterpreter. What was the infected PID?
Nous avons déjà trouvé le processus malveillant dans Q.4 dont le nom est « **UWkpjFjDzM.exe »** et le PID **est 3496**. Donc, la MIP infectée est « **3496** ».