> [!warning] ⚠️
> ***Cicada*** est une machine Windows facile à complexe, conçue pour les débutants en énumération et exploitation d'Active Directory. Sur cette machine, les joueurs devront énumérer le domaine, identifier les utilisateurs, parcourir les partages, découvrir les mots de passe en clair stockés dans les fichiers, exécuter une pulvérisation de mots de passe et utiliser «***SeBackupPrivilege***» pour compromettre complètement le système.

### Reconnaissance

![](images/image.png)

Plusieurs ports ouverts dont la smb,
Essayons de lister les partages disponibles sur cette machines.

### Exploitation

Vérifiez les partages anonymes

![](images/image-1.png)

On se connecte au partage HR (le partage par défaut avec un accès invité) pour voir le contenue . la connexion au DEV requiet une authentification, ce qu’on n’a pas encore.

![](images/image-2.png)

    Ci-dessous le contenue du fichier **Notice from HR.tx**   

![](images/image-3.png)

Une info cruciale se cache dans ce fichier : Le mot de passe par défaut du groupe CICADA.

On peut essayer une attaque RID brute-force **(deviner les identifiants d’utilisateurs sur un système Windows en testant des valeurs de **RID** (Relative Identifier) via le protocole SMB) **pour découvrir les noms d’utilisateurs présents sur le système

![](images/image-4.png)

On répertories les noms d’utilisateurs dans un fichier .txt.
Une fois nous avons les users, on peut tenter une énumération des comptes AD actives ou valide via Kerbrute (Kerbrute est un outil qui permet d’énumérer les utilisateurs d’un domaine Active Directory et de tester des mots de passe via Kerberos.)

![](images/image-5.png)

On voit donc les utilisateurs actifs dans l’AD, quon va remplacer dans le fichier users.txt
Maintenant qu’on a les users valides, faisons un password spayway pour voir qui utilisent encoire le mot de passe par défaut présent dans le fichier notice 

![](images/image-6.png)

**michael.wrightson** est donc l’user qui utilise encore le mot de passe par défaut.

D’abord nous avons tenter un attaque asrep et kerborasting mais aucun compte vulnéables à ses attaques.

![](images/image-7.png)

Alors On pourra l’utiliser pour essayer d’extraire des infos de l’AD avec ldapdomaindump

![](images/image-8.png)

Plusieus fichiers sont générés. En examinant un des fichiers générés (le domains_users.json), on tombe sur cette info :

Et dans les métadonnées, on trouve

![](images/image-9.png)

Les crédentiales de **Davide Orelious** qui a laissé ces données dans les métadonnées de l’AD

Avec ces info, on peut essayer de se connecter au partage DEV

![](images/image-10.png)

Et oui, on a pu se connecter et télécharger le fichier qui s’y trouve. La sortie du fichier Backup_script.ps1 donne

![](images/image-11.png)

Les idendifiant de connection de emily.oscars.

De ces infos on peut tenter avoir un shell avec la machines via evil-winrm (Evil-WinRM est un outil qui permet d’obtenir un accès distant interactif (shell) à une machine Windows via WinRM (Windows Remote Management), souvent utilisé en post-exploitation sur Active Directory.)

![](images/image-12.png)

Et voilà nous avons un shell.
Dans le Dossier Desktop, on trouve notre flag utilisateurs

![](images/image-13.png)

Cherchons les privilèges de l’utilisateurs

![](images/image-14.png)

![](images/image-15.png)

Maintenant on passe à l’extraction.

![](images/image-16.png)

Ou avec 

![](images/image-17.png)

On a donc le hash de l’admin alors essayons de nous connecter via evil-winrm

![](images/image-18.png)

Et voilà. Infiltration réussie