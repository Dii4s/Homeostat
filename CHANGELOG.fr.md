# Versions

🇬🇧 [In English](CHANGELOG.md)

Ce fichier et sa version anglaise alimentent la description des Releases GitHub : une section par version, la plus récente
en haut. La CI refuse une version absente de l'un des deux.

## 0.3.15

- **Failles (CVE) facultatives** : désactivées par défaut, à l'installation comme à la mise à niveau. Pour les activer : **Intégrations → Failles (CVE)**, où le volume téléchargé et la mémoire utilisée sont annoncés avant.
- **Failles Debian** : la liste utilisée par la 0.3.14 s'arrêtait à octobre 2024. Homeostat lit maintenant celle qui est tenue à jour, et refuse une liste trop ancienne au lieu de la croire à jour.
- **Failles Windows** : les bulletins de Microsoft n'étaient jamais lus, et téléchargés pour rien toutes les 2 heures. Une réponse illisible n'est plus redemandée avant le lendemain.
- **Conteneurs LXC** : le redémarrage est bien vu. Avant, une alerte « Redémarrage non confirmé » s'ouvrait à tort, et la vérification après patch n'était pas lancée.
- **`smartmontools`** : proposé seulement si la machine a un disque lisible, donc plus sur un Raspberry Pi avec carte SD. Son service est désactivé s'il ne trouve rien à surveiller, au lieu de rester en échec.
- **Santé des disques** : les disques VirtIO d'une machine virtuelle Windows ne sont plus montrés, « 0 » devient « Disque 0 », « Aucun disque lisible » est écrit quand c'est le cas, et l'usure est masquée quand `smartctl` ne connaît pas le modèle.
- **Ajout d'une machine Debian** : la commande marche aussi en root sans `sudo`.
- **Homepage** : l'adresse d'Homeostat se change dans la fenêtre du bloc à coller.
- **Scripts** : exemples PowerShell pour une machine Windows.

**Mise à niveau** : le serveur d'abord, puis les agents.

- **Failles (CVE)** : à réactiver si vous les utilisiez. Les anciennes listes sont effacées.
- **Agents** : « Mettre à jour l'agent » pour les conteneurs LXC, `smartmontools` et les disques virtuels.
- **Raspberry Pi en alerte à cause de `smartmontools`** : `sudo apt remove smartmontools`.
- **Base de données** : une migration automatique au démarrage, qui n'efface que les listes de failles. Pour revenir ensuite à la 0.3.14, il faut restaurer une sauvegarde faite avant.

## 0.3.14

- **Sources des mises à jour** : pour chaque machine Debian, la liste de ses dépôts apt, avec le fichier qui les déclare et s'ils répondent. Chaque mise à jour indique le dépôt d'où elle vient. Homeostat ne change rien sur la machine.
- **Failles corrigées (CVE)** : chaque mise à jour montre les failles qu'elle corrige, leur gravité, et si elles sont déjà exploitées par des attaquants. Pour Debian et Windows Update.
- **Scripts avant et après un patch**, par machine ou par groupe, réservés aux administrateurs. Si le script d'avant échoue, le patch est annulé.
- **Vérification après un patch**, facultative : service démarré, port ouvert ou page web qui répond. Une alerte s'ouvre si quelque chose ne revient pas. Bouton **Vérifier** pour la lancer à la main.
- **Fin de support** de Debian et de Windows : date sur la page de la machine, alerte 90 jours avant.
- **Santé des disques** (SMART) : état, température, usure et secteurs défectueux, avec une alerte. Sur une machine Debian physique, un bouton installe `smartmontools`, qui sert à les lire.
- **Widget Homepage** : quatre compteurs en nombre de machines (sécurité, mises à jour, à redémarrer, problèmes) et la liste des machines à traiter, cliquable. Le bloc à coller est dans **Intégrations → Homepage**.
- **Mode maintenance** : bouton sur la page d'une machine, pour couper ses alertes pendant 1 h, 4 h, jusqu'au lendemain ou 7 jours. Les patchs planifiés continuent ; ce qui n'est pas réglé à la fin est signalé.
- **Résumé hebdomadaire** : un message par semaine avec les patchs faits, les échecs et les machines à traiter. À cocher dans une notification, dans les paramètres.
- **Export CSV** : bouton **Exporter** sur la page Hosts, pour les machines affichées.
- **README** : ce qu'il faut installer avant (`curl`, `sudo`…), pour le serveur et les machines.

**Mise à niveau** : le serveur d'abord, puis les agents.

- **Agents** : « Mettre à jour l'agent » pour avoir les dépôts, les failles Debian, les scripts, les vérifications et la santé des disques. Les agents plus anciens continuent de marcher sans ; un patch avec scripts leur est refusé.
- **Accès sortant du serveur** : les listes de failles sont téléchargées une fois par jour depuis `osv-vulnerabilities.storage.googleapis.com`, `raw.githubusercontent.com` et `api.msrc.microsoft.com`. Rien de votre parc n'est envoyé. Une liste est gardée 7 jours au plus. Pour changer cette durée ou tout arrêter : **Intégrations → Failles (CVE)**.
- **Modèle Zabbix** : à réimporter seulement pour qu'il se taise aussi pendant une maintenance, après la mise à jour du serveur.
- **Base de données** : deux migrations automatiques au démarrage (colonnes ajoutées aux hosts et aux mises à jour, deux tables), aucune donnée touchée. Pour revenir ensuite à la 0.3.13, il faut restaurer une sauvegarde faite avant.

## 0.3.13

- **Renommer une machine** : crayon à côté de son nom, sur sa page. Zabbix, Portainer, la politique et l'historique suivent ; le nom d'hôte de la machine ne change pas.
- **Processeur et mémoire** : modèle, nombre de cœurs et de threads, et RAM, dans l'onglet **Système** de la machine.
- **« Contacts » devient « Notifications »**, dans les paramètres. Ce qui est déjà réglé reste en place.
- **Notes de version** : dans la fenêtre « Version », en français ou en anglais selon la langue de l'application. Les Releases GitHub et la documentation technique existent aussi dans les deux langues.

**Mise à niveau** : le serveur d'abord, puis les agents.

- **Agents** : « Mettre à jour l'agent » pour avoir le processeur et la mémoire. Les agents plus anciens continuent de marcher sans.
- **Modèle Zabbix** : inchangé, rien à réimporter.
- **Base de données** : une migration automatique au démarrage (une colonne ajoutée aux hosts), aucune donnée touchée. Pour revenir ensuite à la 0.3.12, il faut restaurer une sauvegarde faite avant.

## 0.3.12

- **Correction, scans refusés** : lancer le scan de tout le parc pouvait en faire échouer un ou deux, avec « erreur interne (base de données) ». Quand plusieurs hosts répondaient ensemble, la base refusait une écriture au lieu d'attendre son tour. Inventaires, alertes et relevés Portainer attendent maintenant.
- **Correction, alertes** : quand le contrôle périodique tombait en même temps qu'un inventaire, une alerte pouvait revenir un instant à son état d'avant.
- **Agent** : un inventaire refusé par un serveur occupé ou en redémarrage est renvoyé trois fois en moins d'une minute, au lieu de marquer le scan en échec.
- **Version d'Homeostat** : la vérification ne demande plus de jeton GitHub. La fenêtre « Version » montre les nouveautés de toutes les versions sorties depuis la vôtre, et la commande de mise à jour à copier (paquet Debian ou Docker).
- **Contacts** : un message à la sortie d'une nouvelle version d'Homeostat, pour les contacts qui ont l'événement « Nouvelle version sur GitHub ».
- **Licence** : droits réservés, dans le fichier `LICENSE`.

**Mise à niveau** : mettre à jour le serveur suffit pour corriger les scans.

- **Agents** : facultatif. Les agents 0.3.10 et 0.3.11 profitent de la correction du serveur ; ils portent la mention « Agent ancien ».
- **Modèle Zabbix** : inchangé, rien à réimporter.
- **Base de données** : une migration automatique au démarrage (deux colonnes ajoutées à la table de la version publiée), aucune donnée touchée. Pour revenir ensuite à la 0.3.11, il faut restaurer une sauvegarde faite avant.

## 0.3.11

- **Couleur d'un groupe** : une palette de 40 couleurs, visible dès l'ouverture de la fenêtre. Un clic suffit et l'aperçu suit. En dessous, un carré de nuances et une barre de teinte pour affiner à la souris ou au clavier. Le code `#RRGGBB` devient facultatif. Une couleur déjà prise porte un point, avec le nom du groupe au survol.
- **Tâches** : bouton « Actualiser » et heure du dernier rafraîchissement, comme sur la page Hosts. Filtres, lots dépliés et position dans la liste sont gardés.
- **Sécurité, fichiers d'installation** : `/install.sh`, `/install.ps1`, `/downloads/*` et `/api/v1/downloads` ne sont plus servis en permanence, ni sur 7171 ni sur 7272. Ils s'ouvrent quand un host attend son agent (jeton valide) et se referment 30 minutes après son enrôlement, ou à l'expiration du jeton. Le reste du temps : erreur 404. Un agent enrôlé peut toujours télécharger sa mise à jour, et un administrateur connecté les fichiers de la page Paramètres.

**Mise à niveau** : mettre à jour le serveur suffit. L'agent 0.3.11 est identique au 0.3.10, à son numéro près : le mettre à jour est facultatif, mais les agents 0.3.10 portent la mention « Agent ancien ». C'est l'occasion d'essayer le bouton « Mettre à jour l'agent », sur un host d'abord. Une ancienne commande d'installation ne peut plus être relancée telle quelle : en prendre une nouvelle avec « Réenrôler », ou installer le paquet de la Release.

## 0.3.10

- **Scan perdu** : un inventaire que l'agent n'a pas pu remettre (serveur arrêté, redémarrage simultané) repart dès que le contact revient, au lieu d'attendre l'intervalle suivant, parfois le lendemain. Après un démarrage, « Redémarrage requis » et la durée de marche se corrigent donc en quelques minutes. Si les dépôts ne répondaient pas encore, la recherche est refaite plusieurs fois.
- La fiche d'un host signale un **inventaire en retard** par rapport au rythme prévu.
- **Zabbix, sécurité** : l'adresse d'exemple du modèle menait vers un vrai domaine, qui aurait pu recevoir le jeton de supervision. Elle est remplacée par une adresse qui ne mène nulle part, et une alerte « Adresse Homeostat non réglée » demande de la remplir.
- « Ajouter un host » prévient quand aucune adresse IP de secours n'est réglée, et explique les erreurs `curl: (6)`, `(7)` et `(28)`.
- **Version** : la dernière version publiée est vérifiée à chaque connexion et une fois par jour, même sans l'intégration GitHub. Un clic sur la version, sous le logo, montre le résultat, la raison d'un échec et quoi faire. Le dépôt étant privé, il faut un jeton GitHub : il s'enregistre directement là. La vérification automatique peut s'arrêter au même endroit.
- **Patchs devient Tâches** dans le menu et partout où il s'agit aussi de scans, de conteneurs ou de redémarrages. Une action sur plusieurs hosts forme une seule ligne, « Scan de 11 hosts : 8 terminés, 2 en cours, 1 en échec », à déplier. Les tâches en cours passent en premier, et le message affiché après une action mène à la tâche.
- **Hosts** : bouton « Actualiser » et heure du dernier rafraîchissement, sans perdre filtres ni sélection. « Mettre à jour les conteneurs » est grisé si un des hosts choisis n'a pas la gestion Docker, avec leurs noms au survol. Le même bouton existe sur la page d'un groupe.
- **Couleur des groupes** : jaune, turquoise, rose et marron en plus, et une couleur libre (`#FF0000`), avec un aperçu en thème clair et sombre.
- **Langue** : français, anglais ou espagnol, dans la section Système du menu. Elle vaut pour toute l'application, page de connexion, alertes, notifications et scripts d'installation compris, sans redémarrer le serveur. Le journal d'une tâche reste tel que l'agent l'a écrit.
- **Zabbix** : le modèle est proposé dans la langue de l'application, avec le choix des autres.
- **Mettre à jour l'agent** depuis la fiche d'un host, ou pour plusieurs depuis la liste. Un agent plus ancien que le serveur porte la mention « Agent ancien ». Rien n'est automatique.
  - Le fichier vient du serveur Homeostat ; son empreinte est vérifiée et il est essayé avant de remplacer quoi que ce soit. Une tâche en cours se termine d'abord.
  - Si le nouvel agent ne joint pas le serveur en deux minutes, l'ancien revient tout seul.
  - Sur plusieurs hosts, un seul par système passe d'abord. Les autres attendent qu'il réussisse.
- Le logo peut s'afficher depuis une autre page (Homepage, Dashy…). Tout le reste demeure réservé à Homeostat.
- Journal du conteneur sans codes de couleur, et plus d'erreur `closed pool` à l'arrêt.

**Mise à niveau** : mettre à jour le serveur, puis **les agents, une dernière fois à la main** : la correction des scans perdus est dans l'agent, et le bouton « Mettre à jour l'agent » ne marche qu'à partir d'un agent 0.3.10. Les agents 0.3.9 et antérieurs continuent de fonctionner, mais leur bouton renvoie à la commande d'installation (« Réenrôler »). Sous Debian, `apt install ./homeostat-agent_0.3.10_<architecture>.deb` suffit. Réimporter le modèle Zabbix : une macro déjà remplie sur le host garde sa valeur. Si le jeton a été créé avant que l'adresse soit réglée dans Zabbix, le remplacer par précaution.

## 0.3.9

- **Agent arm64** : Raspberry Pi et autres Debian 64 bits. La commande d'installation choisit toute seule entre amd64 et arm64, et « Ajouter un host » montre les architectures disponibles. Si le serveur n'a pas l'agent de la machine, l'installation le dit clairement.
- Raspberry Pi : les noyaux de Raspberry Pi OS sont reconnus par la catégorie bannie « Noyau Linux » et par « Redémarrage requis ». Ses dépôts ne sont pas proposés dans le suivi GitHub.
- Les paquets de l'agent publiés ici s'installent aussi sur Debian 12 ; ils demandaient jusque-là Debian 13.
- **Version à côté du logo**, avec « à jour » ou la nouvelle version disponible. Il faut l'intégration GitHub activée et un jeton qui peut lire ce dépôt privé ; sinon elle indique « non vérifiée ».
- **Couleur des groupes** : gris, bleu, vert, orange, rouge ou violet, partout où le nom du groupe apparaît. Aucune par défaut.
- **Changer de groupe** plusieurs hosts d'un coup depuis la liste, et « Ajouter des hosts » depuis la page d'un groupe. Un avertissement s'affiche si le groupe d'arrivée a sa propre politique. Une ligne d'audit par host.
- Windows : `MapsBroker` ne déclenche plus l'alerte « Services ». Tout autre service peut être ignoré host par host depuis sa fiche.

**Mise à niveau** : mettre à jour le serveur. Rien à faire sur les agents déjà installés. En Docker, le premier build est plus long (agent arm64 en plus). Pour un Raspberry Pi, ouvrir le port 7171 vers le serveur, puis « Ajouter un host ».

## 0.3.8

- Nouvelle page **Intégrations** (menu Système), réservée aux administrateurs pour les réglages. Tout y est désactivé par défaut. Zabbix y est déplacé depuis Paramètres ; son jeton continue de fonctionner.
- **Portainer** : une fois relié, ses stacks apparaissent dans l'onglet Conteneurs du host, avec les nouvelles versions d'images. « Mettre à jour » demande à Portainer de les redéployer depuis Git. Si la nouvelle version ne démarre pas, l'ancienne image est remise.
  - Manuel par défaut, même si la politique du host est automatique. L'automatique s'active stack par stack, et l'ordre de passage se choisit.
  - Jamais démarrée ni redéployée : une stack arrêtée, celle d'Homeostat, Portainer lui-même.
  - Un conteneur qui passe par le réseau d'un autre (VPN) est redéployé après lui.
  - La clé API est chiffrée et n'est envoyée qu'à un certificat reconnu ou accepté. Les variables des stacks ne sont ni enregistrées ni affichées.
- **GitHub** : signale la version publiée par un projet quand apt ne la propose pas encore, sur la fiche du host et dans Logiciels. Rien n'est installé et le host reste « à jour ». Les paquets installés hors des dépôts Debian et Proxmox dont la page est sur GitHub sont proposés ; un projet peut aussi être ajouté à la main.
- Une version peut être ignorée jusqu'à la suivante. Nouvel événement « Nouvelle version sur GitHub » dans les contacts, envoyé une fois par version.
- Changer de page pendant le chargement d'une fiche ne ramène plus à la fiche.

**Mise à niveau** : le serveur suffit. Les projets GitHub proposés demandent en plus un agent de cette version ; l'ajout à la main marche avec les anciens. Pour Portainer, ouvrir le pare-feu du serveur vers son port (9443 en général). Un redéploiement recrée tous les conteneurs de la stack, même ceux déjà à jour. Créer ou révoquer le jeton Zabbix demande maintenant un compte administrateur.

## 0.3.7

Corrections uniquement, issues du passage en production de la 0.3.6.

- Agent Windows 0.3.6 inutilisable : il plantait dès le démarrage (`0xC0000005`). Son code n'avait pas changé, mais il avait été compilé par une version de Rust plus récente. La version de Rust est maintenant fixée, et une version n'est publiée que si son agent démarre sous Windows.
- Installateur Windows : le nouvel agent est essayé avant de toucher à celui en place. Si l'installation échoue, l'ancien agent est remis et son service relancé.

**Mise à niveau** : mettre à jour le serveur, puis relancer la commande d'installation sur les machines Windows. Les agents Debian peuvent rester en 0.3.6.

## 0.3.6

> **Ne pas installer l'agent Windows de cette version** : il plante au démarrage. Le serveur et l'agent Debian ne sont pas touchés.

Corrections uniquement, issues des essais de la 0.3.5.

- Passage de la 0.3.4 : si les sauvegardes s'écrivaient déjà sur le disque du serveur faute de partage monté, les contacts sont maintenant prévenus.
- Fausse alerte « partage non monté » après une mise à jour ou la restauration d'une sauvegarde 0.3.4, alors que le partage était monté.
- Le message distingue un partage non monté d'un autre partage monté au même endroit.
- Ouvrir une sauvegarde puis annuler n'écrit plus « restaurée » dans le journal du service.
- Documentation : installation depuis les Releases, mise à jour, et commandes de sauvegarde sur un partage NFS.

**Mise à niveau** : seul le serveur change. Les agents 0.3.4 et 0.3.5 peuvent rester en place.

## 0.3.5

Corrections uniquement, issues des essais de la 0.3.4.

**Sauvegarde**

- `homeostat-server restore` avec un mauvais mot de passe ou un fichier abîmé empêchait le serveur de démarrer au redémarrage suivant. La commande ne laisse plus rien derrière elle.
- Partage réseau non monté : la sauvegarde s'écrivait sur le disque du serveur et s'annonçait réussie. Elle échoue maintenant, n'écrit rien et prévient les contacts.
- Une sauvegarde qui échoue est rappelée aux contacts chaque jour, et plus seulement la première fois.
- Coupure de courant juste après avoir confirmé une restauration : la confirmation n'est plus oubliée.
- `homeostat-server backup -o` : un dossier créé par la commande appartient au service.

**Agents**

- Serveur redémarré avant que le réseau soit prêt : le certificat du port 7171 perdait l'IP de secours. Seuls les agents réglés sur la vérification stricte du nom étaient touchés.
- `homeostat-server info` ne modifie plus ce certificat.

**Interface**

- Une fenêtre ouverte se ferme quand on change de page.
- Trop de mauvais codes de double authentification : le message le dit tout de suite.

**Mise à niveau** : seul le serveur change. Les agents 0.3.4 peuvent rester en place. Si les sauvegardes vont sur un partage, vérifier qu'il est monté.

## 0.3.4

**Comptes et droits**

- Double authentification : code à 6 chiffres d'une application (Google Authenticator, Microsoft Authenticator, Aegis, Bitwarden…) et 10 codes de secours. Facultative ; un administrateur peut l'imposer aux comptes qui modifient, ou à tous.
- Groupes d'utilisateurs : pour chaque rubrique, aucun droit, lecture, ou lecture et modification, sur tout le parc ou certains groupes de hosts. Nouveau rôle « Selon ses groupes », sans aucun droit de base.
- « Paramètres » n'est plus visible que des administrateurs et des groupes qui y ont droit.
- Page « Mon compte » : mot de passe et double authentification (clic sur son nom, en bas du menu).

**Sauvegarde**

- Sauvegarde automatique chaque jour, chiffrée par mot de passe, dans le dossier de votre choix. Un échec prévient les contacts.
- Restauration et import depuis l'interface ou en ligne de commande : le contenu est montré avant de remplacer la configuration actuelle, qui est gardée de côté.

**Agents**

- Un agent joint le serveur par son nom, puis par son IP si le nom ne répond pas, et revient au nom dès que possible. Les adresses se règlent dans Paramètres. Une commande d'installation est proposée pour chacune.

**Corrections**

- Bibliothèques LDAP et SQLite mises à jour : les 9 failles connues signalées par `cargo audit` sont corrigées.
- Retirer un host de son groupe (« Aucun groupe ») n'avait aucun effet.

**Mise à niveau** : le serveur d'abord, puis les agents (l'adresse de secours demande le nouvel agent). Tout le monde devra se reconnecter une fois. Pas de réenrôlement. Aucun retour à une version précédente possible sans reprendre une copie des données : faites-en une avant.

## 0.3.3

Corrections uniquement, issues des essais de la 0.3.2.

- Machine redémarrée au moment où un job lui est remis : il repart dès que l'agent rappelle. Il bloquait les suivants du même type pendant 10 minutes.
- Page d'un host : les boutons et les onglets ne bougent plus quand une opération commence ou se termine.

**Mise à niveau** : seul le serveur change. Les agents 0.3.2 peuvent rester en place ; mettre à jour les plus anciens.

## 0.3.2

Corrections uniquement, issues des essais de la 0.3.1.

- Coupure de la machine juste après le lancement d'un job : il restait « en cours » jusqu'à 4 h et bloquait les suivants du même type. L'agent garde maintenant sa trace sur le disque, et le reprend ou le met en échec à son retour.
- Si l'agent a quand même perdu un job, le serveur le met en échec en 2 minutes environ. Cela débloque aussi un job déjà coincé, dès que l'agent est à jour.
- Un job clos faute de réponse de l'agent (perdu, ou délai dépassé) ouvre maintenant une alerte et prévient les contacts, comme un autre échec.
- `SHA256SUMS` porte les noms des fichiers de la Release : `sha256sum -c SHA256SUMS` fonctionne dans le dossier de téléchargement.

**Mise à niveau** : serveur et agents, dans n'importe quel ordre. La correction demande les deux. Pas de réenrôlement.

## 0.3.1

Corrections uniquement, issues des essais de la 0.3.0.

**Conteneurs**

- Coupure de la machine pendant la mise à jour d'un service dont d'autres conteneurs utilisent le réseau (VPN) : ces conteneurs restaient arrêtés alors que le job était réussi. Ils sont maintenant recréés à la reprise.
- Si l'un d'eux ne peut pas être recréé, le job est en échec au lieu d'un simple avertissement.
- Un conteneur dont le réseau a disparu est marqué « À recréer », avec une alerte critique et la commande à lancer.
- Avec « Nettoyer après un patch réussi », l'image d'une version refusée est supprimée.

**Serveur**

- La mise à jour du paquet ne pose plus de question sur `server.toml` et n'échoue plus sans terminal. Le fichier en place est gardé. Une mise à jour vers 0.3.0 restée bloquée se termine en installant la 0.3.1.
- Après un redémarrage du serveur, Zabbix et la console n'annoncent plus tout le parc hors ligne.
- Telegram : « jeton du bot refusé par Telegram » au lieu de « réponse 401 Unauthorized Unauthorized ».

**Agents**

- Debian : un autre `apt` en cours n'ouvre plus une fausse alerte « dépôts injoignables », l'agent attend son tour (10 min au plus).
- Windows : les définitions de Defender comptent comme des mises à jour de sécurité. Avec « Sécurité uniquement », elles sont donc installées automatiquement.

**Mise à niveau** : serveur, puis agents (les corrections des conteneurs, d'apt et de Windows sont dans l'agent). Pas de réenrôlement.

## 0.3.0

**Nouveautés**

- **Contacts** (Paramètres → Contacts) : e-mail (SMTP), Discord, Telegram, ntfy, Gotify et webhook. Chaque contact a ses événements et un bouton d'essai.
- **Conteneurs Docker Compose** : case « Cette machine a Docker » à l'ajout d'un host, ou onglet Conteneurs ensuite.
  - Si Docker ou Compose manque, l'onglet montre ce qui a été cherché, ce qui manque et la commande pour corriger.
  - Mise à jour service par service. Si la nouvelle image ne démarre pas, l'ancienne est remise en service et cette version n'est plus proposée automatiquement.
  - Un conteneur peut être banni, sur le host ou dans une politique (`docker:postgres*`).
- **Fréquence de vérification** : 5 min, 30 min, 1 h, 1 jour ou personnalisée, avec toutes les mises à jour ou la sécurité uniquement.
- **Zabbix** (Paramètres → Zabbix) : un fichier pour 7.0 LTS et un pour 8.0, chacun avec un modèle pour un serveur natif et un pour un serveur en conteneur.

**Changements**

- Le mode « Instantané » s'appelle maintenant « Automatique ». Les politiques existantes sont conservées.
- Après un échec, le mode automatique reprend dès qu'une mise à jour a réussi, sans attendre la fin de l'heure.

**À savoir**

- Le retour à l'ancienne image ne restaure pas les données d'un conteneur : bannir les bases de données, ou les sauvegarder avant.
- « Sécurité uniquement » ne filtre pas les conteneurs : un registre ne dit pas si une image corrige une faille.

**Mise à niveau** : installer le nouveau serveur, la base est migrée au démarrage. Seule la gestion des conteneurs demande un agent 0.3.0 ; il s'installe sans réenrôler la machine.

## 0.2.0

**Nouveautés**

- **Nouvelle interface** : thèmes sombre et clair, menu par sections avec compteurs.
- **Dashboard** : état du parc, systèmes, mises à jour en attente sur 30 jours, alertes ouvertes.
- **Journal en direct** des patchs, avec étapes et avancement.
- **Page Alertes** : gravité, historique, résolution automatique ou manuelle.
- **Recherche globale** (`Ctrl K`) dans les hosts, les paquets et les patchs.
- **Suivi de l'ajout d'un host** : agent connecté, inventaire reçu, prêt.

**Corrections**

- La sélection de mises à jour n'est plus perdue quand la fiche du host se rafraîchit.

**Mise à niveau** : l'ordre serveur / agents n'a pas d'importance. Le journal en direct demande un agent 0.2.0.

## 0.1.3

**Nouveautés**

- **Contrôle après redémarrage** : quand Homeostat redémarre une machine, il vérifie qu'elle revient et qu'aucun service n'est tombé en échec. Le bilan est dans le job et sur la fiche du host.
- Webhooks `host.reboot_timeout`, `host.reboot_failed_units` et `host.rebooted`.

**Corrections**

- Relancer la commande d'installation sur une machine déjà enrôlée ne casse plus rien : le certificat est conservé.
- Les scripts gardent des fins de ligne Linux, même dans un clone fait sous Windows.

## 0.1.2

**Nouveautés**

- **Webhooks hors ligne et de retour** (`host.offline`, `host.online`), une seule fois par absence.
- **Espace disque** : alerte avant qu'un patch n'échoue faute de place (`/`, `/boot`, `/var` et volumes Windows).
- Les paquets retenus par `apt-mark hold` sont affichés comme tels.
- Option **Nettoyer après un patch réussi** (`apt-get autoremove`), désactivée par défaut.
- Les applications Windows installées pour un seul utilisateur sont listées, avec un avertissement.

**Corrections**

- Une réparation interrompue est reprise, et n'est déclarée réussie que si dpkg et apt sont vraiment sains.
- Les paquets à moitié installés sont réinstallés.
- Après une coupure, un patch ne reste plus « envoyé » pendant 10 minutes.
- Après la reprise d'un patch interrompu, le redémarrage prévu a bien lieu, dans la fenêtre de maintenance.
- L'aperçu d'une réparation compte aussi les paquets à configurer.
- Les accents de la commande d'installation Windows s'affichent correctement.

## 0.1.1

**Corrections du patch Debian**

- apt et dpkg continuent si l'agent s'arrête pendant un patch ; l'agent reprend ensuite le job et rapporte le vrai résultat.
- « Redémarrage requis » n'est plus affiché en permanence.
- Dépôts injoignables : l'erreur est signalée, la dernière liste connue est gardée et aucun patch n'est lancé.
- Plus de redémarrage après un patch en échec ou si des paquets sont mal configurés.
- Le bilan est calculé sur l'état réel des paquets, et l'erreur affichée nomme le paquet en cause.
- Un patch planifié ne part plus jusqu'à 59 secondes en avance.

**Nouveautés**

- Job **Réparer**, avec un aperçu des suppressions avant de les appliquer.
- **Fenêtre de maintenance** : un patch planifié qui n'a pas pu démarrer à temps est reporté au créneau suivant.
- Un job bloqué peut être abandonné.

**Sécurité**

- Le mot de passe administrateur initial n'est plus écrit dans les journaux, et doit être changé à la première connexion.

**Mise à niveau depuis la 0.1.0** : installer l'agent 0.1.1 à la main (`apt install ./homeostat-agent_0.1.1-1_amd64.deb`) **avant** de lancer un patch. Si un patch met à jour l'agent 0.1.0, dpkg est interrompu et la machine est à réparer.

## 0.1.0

Première version (tag seul, sans Release).

- Serveur avec interface web (7272) et canal agents mTLS (7171) ; agents Debian 13 et Windows.
- Mises à jour apt, Windows Update et winget : manuelles, instantanées ou planifiées, par host, groupe ou pour tout le parc.
- Bannissement de mises à jour par catégorie ou une par une.
- Comptes locaux, LDAP / Active Directory et OIDC, avec trois rôles et un journal d'audit.
- Installation par paquet `.deb` ou Docker.
