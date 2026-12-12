Développez des compétences pratiques en matière d'analyse forensique de la mémoire Windows à l'aide de Volatility en détectant les indicateurs de logiciels malveillants, en analysant les processus suspects et en identifiant les injections de code et les DLL non autorisées dans un système compromis

Avant de commencer il est crucial de vérifier l'intégrité du dump mémoire et ou montrer l'état avant analyse pour la conservation des preuves. 
![](images/BlackEnergy-2026-08-28.png)
## 1- Le meilleur profile pour cette machine
Pour connaitre cela, nous allons utiliser le plugin windows.info
```
 vol -f CYBERDEF-567078-20230213-171333.raw windows.info
```
![](images/BlackEnergy-2026-08-28-1.png)
`Is64Bit` = **False** → la machine tourne en **32 bits** (architecture x86)
Comme on peut le voir sur la capture, il s'agit de Machine Windows XP SP3 32 bits (x86), mono-processeur, dump mémoire capturé le 13 février 2023 à 18h. 

## 2- Combien de service était en cours lorsque le dump a été effectué.
Pour ce fait, nous allons utiliser le plugin windows.pslist au lieu de psscan qui affiche même les processus déjà terminé. 
![](images/BlackEnergy-2026-08-28-2.png)
![](images/BlackEnergy-2026-08-28-3.png)
Au total nous avons 27 proccesus mais attention 
- Si `ExitTime` est **vide/N/A** → le processus était **encore actif** ✅
- Si `ExitTime` contient une date → le processus **avait déjà terminé** avant l'acquisition ❌
Alors la réponse est 19

## 3- Quel est le PID de cmd.exe
D'après la capture à la question 2, on peut voir qu'il s"agit de 1960. 
## 4- Le nom du processus suspect
On peut déjà le voir le PID 964 qui correspond à rootkit.exe qui à son tour  lance le proccessus cmd.exe
## 5- Quel processus présente le risque le plus élevé d'injection de code ?
processus présente le risque le plus élevé d'injection de code ?
Pour répondre à cette question,nous allons utiliser **`windows.malfind`**, le plugin de référence pour détecter l'injection de code en mémoire.il scanne les régions mémoire (VAD - Virtual Address Descriptor) de chaque processus à la recherche de zones qui présentent des caractéristiques suspectes :
```
vol -f CYBERDEF-567078-20230213-171333.raw windows.malfind
```
![](images/BlackEnergy-2026-08-28-4.png)
![](images/BlackEnergy-2026-08-29-2.png)
Le processus `svchost.exe` (PID 880) présente un en-tête PE (`4D 5A` (`MZ`) en début de région = signe fort d'un PE injecté) une région mémoire RWX privée, ce qui constitue une preuve forte d'injection de code et de compromission. De plus le privateMemory=1 (cas unique contrairement aux autres qui se répertent à 10 endroits différents)
## 6- Un fichier particulier est référencé dans le processus récent. Veuillez indiquer le chemin d'accès complet de ce fichier
Vu que notre processus suspect est le 880, alors nous allons utiliser le plugins windows.handles, cela nous permettra d'afficher le chemin complet
```
 vol -f CYBERDEF-567078-20230213-171333.raw windows.handles --pid 880
```
![](images/BlackEnergy-2026-08-29-1.png)
la réponse est donc C:\WINDOWS\system32\drivers\str.sys
## 7- le nom du fichie dll injecté par le processus
Nous allons utilisser le plugins LdrModules.

Il existe plusieurs méthodes d'injection de DLL, notamment :
**Injection au chargement** : cette technique consiste à modifier la table d’adresses d’importation (IAT) d’un processus pour charger une DLL malveillante au démarrage.  
**Injection à l’exécution** : cette technique consiste à utiliser un thread du processus cible pour charger la DLL malveillante.  
**Injection par réflexion** : cette technique consiste à utiliser une DLL spécifiquement conçue pour s’injecter dans un processus sans recourir aux appels d’API Windows classiques.
Nous allons donc cloiser 
**Utilité forensique :** une incohérence entre ces trois flags (ex: `InMem=True` mais `InLoad=False` et `InInit=False`, ou un module absent d'une des listes) peut révéler une **DLL injectée manuellement** (ex: via `manual mapping` ou reflective DLL injection) qui contourne le chargeur normal de Windows (`LdrLoadDll`) — un signe classique d'évasion furtive, contrairement à une DLL chargée normalement où les trois flags sont cohérents.
![](images/BlackEnergy-2026-08-29.png)
Alors le résulat est msxml3r.dll
## 8- What is the base address of the injected DLL?
Nous l'avons déjà obtenue à la question 5, il s'agit de  0x980000