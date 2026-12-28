# Homeostat

Gestion centralisée des mises à jour pour parcs **Debian 13** (amd64 et Raspberry Pi arm64) et **Windows**, écrite en **Rust**.

![Dashboard Homeostat (parc de test)](docs/images/dashboard.png)

<sub>Dashboard sur un parc de test fictif : 12 hosts Debian et Windows.</sub>

- Agents légers (binaire unique) qui remontent **paquets / applications installées** et **mises à jour disponibles** (apt, Windows Update, winget)
- Patch **automatique** (toutes les 5 min, 30 min, 1 h ou 1 jour, tout ou sécurité seulement), **planifié** (jours + heure + fuseau) ou **manuel**, par **host** ou **groupe**
- **Conteneurs Docker Compose** : nouvelles images détectées, mise à jour, retour à l'ancienne si la nouvelle ne démarre pas
- Interface web (port **7272**) : tableau de bord, hosts, planification, alertes, recherche globale (`Ctrl K`), thème clair ou sombre, en français, anglais ou espagnol
- **Journal en direct** des patchs : étape, avancement, sortie d'apt ou de winget
- Canal agents **mTLS** (port **7171**) avec CA interne et enrôlement par jeton à usage unique
- Authentification **locale**, **LDAP / Active Directory**, **OIDC**, avec **double authentification** par application
- **Groupes d'utilisateurs** : lecture ou modification par rubrique, sur tout le parc ou certains groupes de hosts
- **Sauvegarde chiffrée** quotidienne et restauration depuis l'interface
- Déploiement **Docker** ou **paquet `.deb` natif** (le service se crée tout seul)
- Journaux fichiers à rotation, audit complet, sortie de chaque patch
- **Notifications** : e-mail, Discord, Telegram, ntfy, Gotify, webhook
- Modèles **Zabbix** 7.0 LTS et 8.0, serveur natif ou en conteneur
- **Portainer** : met à jour les stacks qu'il a déployées depuis Git, avec retour à l'ancienne image en cas d'échec
- **GitHub** : signale les versions publiées et pas encore dans apt, sans rien installer

📘 **Toute la documentation technique : [`docs/TECHNIQUE.md`](docs/TECHNIQUE.md)** · **Nouveautés par version : [`CHANGELOG.md`](CHANGELOG.md)**

---

## Installation

### 0. Avant de commencer

| Besoin | Détail |
|---|---|
| Machine serveur | Debian 13 (paquet natif) **ou** n'importe quel hôte Docker, amd64 |
| Nom joignable | Un nom DNS ou une IP **par lequel les agents joindront le serveur** (ex. `homeostat.lab.lan`). Il est inscrit dans le certificat présenté aux agents. |
| Pare-feu | **7272/tcp** depuis les postes d'admin (interface web) · **7171/tcp** depuis tous les hosts gérés (agents) |
| Accès aux dépôts | Chaque host télécharge ses MAJ depuis ses sources habituelles (miroirs Debian, Windows Update / WSUS, winget). Le serveur ne relaie pas les paquets. |

Le dépôt est privé : se connecter au préalable avec `gh auth login`, ou télécharger les fichiers depuis la page [Releases](https://github.com/Dii4s/Homeostat/releases) dans un navigateur connecté.

### 1. Installer le serveur — choisir **A** ou **B**

#### A. Docker (le plus simple)

1. Récupérer le projet :

```bash
gh repo clone Dii4s/Homeostat && cd Homeostat
```

2. Dans `docker-compose.yml`, remplacer `HOMEOSTAT_SERVER__PUBLIC_HOST: "patch.example.lan"` par votre nom/IP.
3. Construire et démarrer (premier build ≈ 15 min : il compile aussi les agents Debian amd64 et arm64, et Windows) :

```bash
docker compose up -d --build
```

4. Récupérer le mot de passe `admin` initial :

```bash
docker compose exec homeostat cat /data/initial-admin-password
```

Base, PKI et journaux sont dans le volume `homeostat-data` (`/data` dans le conteneur). L'image est construite localement : rien n'est publié sur un registre.

#### B. Paquet Debian natif

Télécharger la dernière version :

```bash
gh release download -R Dii4s/Homeostat -p 'homeostat-server_*_amd64.deb'
```

L'installer (le paquet contient aussi les agents à distribuer aux hosts) :

```bash
sudo apt install ./homeostat-server_*_amd64.deb
```

L'installation crée l'utilisateur système, les répertoires et le service `homeostat-server` (activé et démarré), puis affiche l'URL. Le mot de passe `admin` initial n'est écrit que dans un fichier (jamais dans les journaux) : `sudo cat /var/lib/homeostat/initial-admin-password`.

| Élément | Emplacement |
|---|---|
| Configuration | `/etc/homeostat/server.toml` (puis `sudo systemctl restart homeostat-server`) |
| Données / PKI | `/var/lib/homeostat/` |
| Journaux | `/var/log/homeostat/` et `journalctl -u homeostat-server` |

### 2. Première connexion

1. Ouvrir `https://<serveur>:7272` (certificat auto-signé au départ : accepter l'exception, ou fournir le vôtre dans `server.toml`, section `[web]`).
2. Se connecter en `admin` avec le mot de passe initial.
3. Le changement de mot de passe est **imposé** à cette première connexion ; le fichier `initial-admin-password` est alors supprimé automatiquement.
4. **Mon compte** (nom en bas du menu) : activer la double authentification et garder les codes de secours.
5. **Paramètres → Sauvegarde** : choisir un mot de passe et activer la sauvegarde quotidienne. Vers un partage réseau, le monter **avant** de régler le dossier.
6. Optionnel : **Utilisateurs** pour créer d'autres comptes ; LDAP/AD et OIDC se configurent dans `server.toml` (voir [`docs/TECHNIQUE.md`](docs/TECHNIQUE.md)).

### 3. Ajouter les machines

**Hosts → Ajouter un host** → nom, **Debian** ou **Windows**, groupe éventuel. L'interface affiche une commande prête à copier, avec un jeton à usage unique valable 24 h.

| Système | Où lancer la commande |
|---|---|
| Debian 12 ou 13, Raspberry Pi OS 64 bits | Terminal sur la machine, avec un compte `sudo` (la commande appelle `sudo bash`) |
| Windows | **PowerShell en tant qu'administrateur** |

La commande vérifie l'empreinte du serveur, installe l'agent en service (`homeostat-agent` sous Debian, `HomeostatAgent` sous Windows) et l'enrôle. Le host passe **En ligne** en moins d'une minute, avec son inventaire : paquets, applications, MAJ disponibles.

### 4. Définir quand patcher

**Planification** (politique globale), ou fiche d'un **groupe** / d'un **host**. La plus précise l'emporte : host > groupe > global.

| Mode | Effet |
|---|---|
| Manuel | Rien d'automatique : bouton **Patcher** sur le host, le groupe, ou en masse |
| Automatique | Vérification toutes les 5 min, 30 min, 1 h ou 1 jour ; ce qui est trouvé est installé aussitôt |
| Planifié | Jours + heure + fuseau (ex. lun–ven 03:00 Europe/Paris) |

Réglages associés : sécurité seulement ou tout, redémarrage (jamais / si requis / toujours), sources (apt, Windows Update, winget), exclusions (`linux-image-*`, `Mozilla.Firefox`…).

**Groupes** : une couleur au choix dans la palette, ou réglée à la souris, *Ajouter des hosts* depuis le groupe, ou *Changer de groupe* sur une sélection de hosts. Un host suit la politique de son groupe : l'interface prévient si elle change.

**Bannir des mises à jour** — dans la même politique (donc héritée global > groupe > host), cochez les catégories à ne jamais installer : bêta / pré-versions, préversions Windows, pilotes (coché par défaut), versions majeures, noyau Linux, backports / testing. Pour une MAJ précise sur un seul host : onglet **Mises à jour** → **Bannir** (réversible avec **Autoriser**). Les MAJ bannies restent affichées avec la raison, ne sont jamais installées (même sélectionnées) et ne comptent pas dans « MAJ en attente ».

**Conteneurs** : cocher **Cette machine a Docker** en ajoutant le host (ou plus tard, onglet **Conteneurs**). Si Docker ou Compose manque, l'onglet dit ce qui a été cherché et comment corriger. Pour les mettre à jour sans intervention, cocher **Mettre aussi à jour les conteneurs** dans la politique.

### 5. Être prévenu et superviser

- **Paramètres → Contacts** : e-mail, Discord, Telegram, ntfy, Gotify ou webhook, avec choix des événements et bouton d'essai.
- **Intégrations** : Zabbix (modèle 7.0 LTS ou 8.0 à importer, jeton à créer), GitHub (projets à suivre, et version d'Homeostat à côté du logo : jeton en lecture sur ce dépôt privé) et Portainer (adresse et clé API ; ses stacks apparaissent ensuite dans l'onglet **Conteneurs** du host).

### 6. Vérifier

- **Dashboard** : état du parc, MAJ en attente et leur évolution, dernières tâches, alertes ouvertes.
- **Tâches** : patchs, scans, conteneurs et redémarrages, avec étapes et journal en direct pendant l'exécution.
- **Journaux** : journal applicatif et audit des actions.

### 7. Mettre à jour Homeostat

Lire les notes de la version ([`CHANGELOG.md`](CHANGELOG.md)) et faire une sauvegarde. Le serveur d'abord, puis les agents si les notes le demandent.

| Installation | Mise à jour du serveur |
|---|---|
| Paquet Debian | Télécharger le nouveau paquet dans un dossier vide et relancer `apt install`, comme à l'installation |
| Docker | `git pull && docker compose up -d --build` |

Les agents, à partir de la 0.3.10 : bouton **Mettre à jour l'agent** sur la fiche d'un host, ou pour plusieurs depuis la page **Hosts**. Si le nouveau ne joint pas le serveur, l'ancien revient tout seul. Un agent antérieur se met à jour une fois avec la commande d'installation (**Réenrôler**).

Restauration d'une sauvegarde et dépannage : [`docs/TECHNIQUE.md`, § 19](docs/TECHNIQUE.md#19-exploitation--sauvegarde-mise-à-jour-dépannage).

### Désinstaller

Serveur, ou agent sur un host Debian :

```bash
sudo apt purge homeostat-server
```

```bash
sudo apt purge homeostat-agent
```

Agent Windows (PowerShell administrateur) :

```powershell
& "$env:ProgramFiles\Homeostat\homeostat-agent.exe" service uninstall
```

Supprimer un host dans l'interface révoque immédiatement son certificat.

---

## Développement

Prérequis et publication d'une version : [`docs/TECHNIQUE.md`, § 18](docs/TECHNIQUE.md#18-build-ci-et-releases).

```bash
cargo test --workspace
```

```bash
cargo run -p homeostat-server -- --config dev.toml run
```

```bash
bash packaging/build-release.sh   # debs + agents (Linux/Windows) dans dist/
```
