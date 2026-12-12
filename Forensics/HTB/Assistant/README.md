Nous avons des raisons de croire que les identifiants d'un ingénieur QA ont fuité, son PC ayant été consulté à distance sans autorisation. Vous disposez des journaux PCA du système Windows 11 compromis. En tant qu'analyste junior, votre responsable vous a demandé d'établir une chronologie minimale, qui pourra être complétée ultérieurement par une analyse détaillée.

D'abord **PCA = Program Compatibility Assistant** (Assistant de compatibilité des programmes). C'est un composant de Windows qui surveille les programmes lancés, surtout les installateurs, pour détecter les problèmes de compatibilité. Pour cela, il enregistre des traces d'exécution dans des fichiers texte, situés dans `C:\Windows\appcompat\pca\`

Pour ce lab, nous avons trois fichier PCA qui recensent les programmes exécutés et leurs événements associés : `PcaAppLaunchDic.txt` indique le dernier lancement de chaque programme, `PcaGeneralDb0.txt` contient les détails des événements (date, type(0 = échec d'installation, 2 = plantage, 3 = résolution/compatibilité), chemin, produit, éditeur, version, identifiant et message), tandis que `PcaGeneralDb1.txt` est vide.
## Tâche 1
**L'attaquant ayant obtenu un accès RDP non autorisé a téléchargé et installé un utilitaire d'archivage. Quel est le chemin d'accès complet du programme d'installation téléchargé ?**

La question recherche un utilitaire de compression téléchargé depuis un dossier de téléchargement, sous la forme d’un fichier d’installation (`.exe` ou `.msi`), et non l’application déjà installée.
- Nous avons ouvert le fichier **PcaAppLaunchDic.txt** et avons cherché dans le dossier téléchargement, des noms qui paraissent être un zip. 
![](images/Assistant-2026-11-23.png)
Nous avons découvert qu'il s'agit de 7z2600-x64.exe (c'est bien un itilitaire de compresssion et sous la forme d'un fichier d'installation). 
- Pour confirmer cela, nous pouvons ouvrir le fichier **PcaGeneralDb0.txt** et rechercher le nom 
![](images/Assistant-2026-11-23-1.png)
Le chemin est donc **C:\Users\cyberjunkie\Downloads\7z2600-x64.exe**

## Tâche 2
**L'installation a échoué une première fois, mais a réussi à installer l'utilitaire au second essai. Quand l'installation a-t-elle réussi ?**
Nous avons vu précédemment que le fichier `PcaGeneralDb0.txt` peut nous donner la réponse à cette question. 
![](images/Assistant-2026-11-23-2.png)
En analysant ce fichier, Le 2026-04-08, à 11:30:26.117, le fichier `7z2600-x64.exe` a provoqué un **plantage (type 2)** avec le code de sortie `0x1`. À 11:30:26.150, l’installation a échoué (**type 0**). 
- En consultant le fichier PcaAppLaunchDic.txt, 
![](images/Assistant-2026-11-23-4.png)
Nous voyons que l'installation a été relancé  à 11:30:37.758, environ 11 secondes plus tard après son échec.
![](images/Assistant-2026-11-23-5.png)
PCA a alors conclu sans erreur (type 3, `result: 0`) à **2026-04-08 11:30:39.242**, ce qui confirme la réussite de l'installation, corroborée par le lancement de `7zFM.exe` à 11:37:07 
![](images/Assistant-2026-11-23-6.png)
La réponse est donc 2026-04-08 11:30:39

## Tâche 3
**Après avoir configuré la collecte de données, un outil en ligne de commande destiné à l'exfiltration potentielle a également été téléchargé. Quel est le nom et la version de cet outil ?**

Après l'installation de 7-Zip à11:30:39, j'ai cherché dans `PcaAppLaunchDic.txt` les exécutables du dossier `Downloads` lancés ensuite. 
![](images/Assistant-2026-11-23-7.png)
Un seul correspond à un outil en ligne de commande de transfert vers le cloud : `C:\Users\cyberjunkie\Downloads\rclone-v1.73.3-windows-amd64\rclone.exe`, lancé à 11:32:00, soit environ 1 minute 20 secondes après l'installation de 7-Zip, ce qui suggère une opération préparée (archivage puis exfiltration). J'ai ensuite confirmé l'identité de l'outil avec `PcaGeneralDb0.txt`, 
![](images/Assistant-2026-11-23-10.png)
qui indique pour `rclone.exe` le produit `rclone`, la version `1.73.3` et l'éditeur `https://rclone.org`, en accord avec le nom du dossier. Le plantage avec le code `0x1` à 11:32:08 est typique d'un outil en ligne de commande lancé par double-clic, sans arguments. 
La réponse est donc rclone v1.73.3

## Tâche 4
**L'outil téléchargé est en ligne de commande, mais il a été exécuté via une interface graphique par l'attaquant, probablement par erreur, ce qui a laissé des traces d'exécution dans les journaux PCA. Suite à cela, l'attaquant a interrompu le processus, celui-ci étant inopérant via l'interface graphique. Quand le processus a-t-il été interrompu ?**

Quand un programme en ligne de commande est lancé par double-clic, Windows ouvre une fenêtre console qui se ferme aussitôt, ou que l'utilisateur ferme. Le programme se termine avec un **code de sortie** (_exit code_) qui indique comment il s'est arrêté. PCA l'enregistre dans `PcaGeneralDb0.txt`
![](images/Assistant-2026-11-23-12.png)
La réponse est donc 2026-04-08 11:32:08

## Tâche 5
**Quand l'acteur malveillant a-t-il commencé le processus de collecte de données, compte tenu des preuves limitées dont nous disposons ?**

![](images/Assistant-2026-11-23-13.png)
Cet horodatage est la meilleure preuve disponible, `PcaAppLaunchDic.txt` ne conservant que le dernier lancement
La réponse est donc 2026-04-08 11:37:07

## Tâche 6
**En effectuant une analyse de proximité temporelle, combien de secondes l'attaquant a-t-il mises pour terminer la collecte de données avant de potentiellement les exfiltrer ?**
![](images/Assistant-2026-11-23-14.png)
L'attaquant a lancé `7zFM.exe` à 11:37:07.600 (`PcaAppLaunchDic.txt`), et PCA a enregistré l'analyse de ce programme à 11:40:03.043 (`PcaGeneralDb0.txt`). L'écart de 175,443 s, soit environ **175 secondes**, représente la durée de la phase de collecte et d'archivage. Windows Terminal est lancé 13 secondes plus tard, ce qui suggère un enchaînement rapide vers l'exfiltration avec rclone

La réponse est donc 175.443
## Tâche 7 
**Des preuves indiquent qu'une invite de commandes Windows Terminal a été exécutée peu après la collecte des données, et il est fort probable que l'attaquant ait utilisé l'utilitaire d'exfiltration de données via la ligne de commande. Ensuite, un outil a été utilisé sur le système pour supprimer définitivement des fichiers et effacer toute trace des outils non autorisés téléchargés. Quel est le chemin d'accès complet de cet utilitaire ? Réponse à la question**

Après l'usage probable de rclone via Windows Terminal (11:40:16), l'attaquant a installé l'outil d'effacement sécurisé Eraser (installateur `Eraser 6.2.0.2996.exe` à 11:42:11) puis l'a exécuté depuis `C:\Program Files\Eraser\Eraser.exe` à 11:43:38, afin de supprimer définitivement les outils téléchargés. Les traces PCA subsistent malgré cela

![](images/Assistant-2026-11-23-15.png)