# Homeostat

**English** · [Français](#francais)

> 🤖 **This application is 100% made by Claude, in Rust.** Code, tests, interface and documentation.

Centralised update management for **Debian** fleets (amd64 and Raspberry Pi arm64) and **Windows** machines.

![Homeostat dashboard (demo fleet)](docs/images/dashboard-en.png)

<sub>Dashboard of a fictional demo fleet: 12 Debian and Windows hosts.</sub>

- Lightweight agents (a single binary) that report **installed packages / applications** and **available updates** (apt, Windows Update, winget)
- **Automatic** patching (every 5 min, 30 min, 1 h or 1 day, everything or security only), **scheduled** (days + time + time zone) or **manual**, per **host** or **group**
- **Docker Compose containers**: new images detected, updated, and rolled back if the new one does not start
- **Agents updated from the interface**, one host first, then the others; the old agent comes back if the new one cannot reach the server
- Web interface (port **7272**): dashboard, hosts, scheduling, alerts, global search (`Ctrl K`), light or dark theme, in English, French or Spanish
- **Live log** of every patch: step, progress, apt or winget output
- **mTLS** agent channel (port **7171**) with an internal CA and single-use enrolment tokens
- **Local**, **LDAP / Active Directory** and **OIDC** authentication, with app-based **two-factor authentication**
- **User groups**: read or write access per section, on the whole fleet or on selected host groups
- Daily **encrypted backup**, restored from the interface
- **Docker** or **native `.deb` package** deployment (the service is created for you)
- Rotating log files, full audit trail, output of every patch
- **Notifications**: e-mail, Discord, Telegram, ntfy, Gotify, webhook, with an optional **weekly summary**
- **Vulnerabilities (CVE)** fixed by each update, with those already exploited (optional, off by default); **apt repositories** of each machine and their state
- **Scripts** before and after a patch, then an optional **check** of services, ports and web pages
- **End of support** of Debian and Windows, and **disk health** (SMART)
- **Maintenance mode**: no alerts for a machine while you work on it
- **CSV export** of the hosts
- **[Homepage](https://gethomepage.dev) widget**: machines with security updates, updates, a pending reboot or a problem, and the list of those needing action
- **Zabbix** 7.0 LTS and 8.0 templates, in English, French or Spanish, for a native or containerised server
- **Portainer**: updates the stacks it deployed from Git, and goes back to the previous image on failure
- **GitHub**: reports releases that are published but not yet in apt, without installing anything

📘 **Full technical documentation: [`docs/TECHNICAL.md`](docs/TECHNICAL.md)** · **What's new in each version: [`CHANGELOG.md`](CHANGELOG.md)**

---

## Getting started

### 0. Before you begin

| You need | Details |
|---|---|
| Server machine | Debian 13 (native package) **or** any Docker host, amd64 |
| Reachable name | A DNS name or IP address **that agents will use to reach the server** (e.g. `homeostat.lab.lan`). It is written into the certificate presented to the agents. |
| Firewall | **7272/tcp** from admin workstations (web interface) · **7171/tcp** from every managed host (agents) |
| Repository access | Each host downloads its updates from its usual sources (Debian mirrors, Windows Update / WSUS, winget). The server does not relay packages. |

**Prerequisites to install**

| Where | What is needed |
|---|---|
| Server, native package | Debian 13 amd64 with `systemd`, plus `curl`, `sudo` and `ca-certificates` |
| Server, Docker | `git`, and Docker with its Compose plugin (`docker compose version` must answer) |
| Debian host | `systemd`, plus `curl` and `ca-certificates` (and `sudo` if you do not install as `root`) |
| Windows host | Nothing to install: Windows PowerShell 5.1 comes with Windows 10, 11 and Server 2016 or later. `winget` is optional, for third-party applications |

A minimal Debian has neither `curl` nor, if a root password was set during installation, `sudo`. As `root` (`su -`), on the server and on each Debian host:

```bash
apt update && apt install -y curl sudo ca-certificates
```

Then either stay `root`, or give your account the right to use `sudo` (sign out and in again afterwards):

```bash
/usr/sbin/usermod -aG sudo <your-account>
```

Everything else is brought in by the packages: no database, web server or runtime to install.

All the files are on the [Releases](https://github.com/Dii4s/Homeostat/releases) page.

### 1. Install the server: choose **A** or **B**

#### A. Docker (the easiest)

1. Get the project:

```bash
git clone https://github.com/Dii4s/Homeostat.git && cd Homeostat
```

2. In `docker-compose.yml`, replace `HOMEOSTAT_SERVER__PUBLIC_HOST: "patch.example.lan"` with your own name or IP address.
3. Build and start (the first build takes about 15 min: it also compiles the Debian amd64 and arm64 agents and the Windows one):

```bash
docker compose up -d --build
```

4. Get the initial `admin` password:

```bash
docker compose exec homeostat cat /data/initial-admin-password
```

Database, PKI and logs live in the `homeostat-data` volume (`/data` in the container). The image is built locally: nothing is published to a registry.

#### B. Native Debian package

Download the latest version:

```bash
curl -fsSL https://api.github.com/repos/Dii4s/Homeostat/releases/latest | grep -o 'https://[^"]*/homeostat-server_[^"]*_amd64\.deb' | xargs curl -fLO
```

Install it (the package also contains the agents to hand out to the hosts):

```bash
sudo apt install ./homeostat-server_*_amd64.deb
```

The installation creates the system user, the directories and the `homeostat-server` service (enabled and started), then prints the URL. The initial `admin` password is only written to a file, never to the logs: `sudo cat /var/lib/homeostat/initial-admin-password`.

| Item | Location |
|---|---|
| Configuration | `/etc/homeostat/server.toml` (then `sudo systemctl restart homeostat-server`) |
| Data / PKI | `/var/lib/homeostat/` |
| Logs | `/var/log/homeostat/` and `journalctl -u homeostat-server` |

### 2. First sign-in

1. Open `https://<server>:7272` (self-signed certificate at first: accept the exception, or provide your own in `server.toml`, `[web]` section).
2. Sign in as `admin` with the initial password.
3. You **must** change the password at this first sign-in; the `initial-admin-password` file is then deleted automatically.
4. The interface starts in French: choose **English** in **Langue**, at the bottom of the menu. It applies to the whole application.
5. **My account** (name at the bottom of the menu): turn on two-factor authentication and keep the recovery codes.
6. **Settings → Backup**: choose a password and turn on the daily backup. For a network share, mount it **before** setting the folder.
7. Optional: **Users** to create more accounts; LDAP/AD and OIDC are configured in `server.toml` (see [`docs/TECHNICAL.md`](docs/TECHNICAL.md)).

### 3. Add machines

**Hosts → Add a host** → name, **Debian** or **Windows**, optional group. The interface shows a command ready to copy, with a single-use token valid for 24 h.

| System | Where to run the command |
|---|---|
| Debian 12 or 13, 64-bit Raspberry Pi OS | Terminal on the machine, as `root` or with a `sudo` account |
| Windows | **PowerShell as administrator** |

The command checks the server's fingerprint, installs the agent as a service (`homeostat-agent` on Debian, `HomeostatAgent` on Windows) and enrols it. The host becomes **Online** in less than a minute, with its inventory: packages, applications, available updates.

The server only hands out the installation files while a host is waiting for its agent, and for 30 minutes after it is enrolled. If an old command answers `404`, get a new one with **Re-enrol** on the host page.

### 4. Choose when to patch

**Scheduling** (global policy), or the page of a **group** or **host**. The most specific one wins: host > group > global.

| Mode | Effect |
|---|---|
| Manual | Nothing automatic: **Patch** button on the host, the group, or a selection |
| Automatic | Checks every 5 min, 30 min, 1 h or 1 day; whatever is found is installed right away |
| Scheduled | Days + time + time zone (e.g. Mon–Fri 03:00 Europe/Paris) |

Related settings: security only or everything, reboot (never / if required / always), sources (apt, Windows Update, winget), exclusions (`linux-image-*`, `Mozilla.Firefox`…).

**Groups**: pick a colour from the palette or fine-tune it with the mouse, *Add hosts* from the group, or *Change group* on a selection of hosts. A host follows its group's policy: the interface warns you if that changes it.

**Banning updates**: in the same policy (so inherited global > group > host), tick the categories that must never be installed: beta / pre-releases, Windows previews, drivers (ticked by default), major versions, Linux kernel, backports / testing. For a single update on a single host: **Updates** tab → **Ban** (undo with **Allow**). Banned updates stay listed with the reason, are never installed (even when selected) and do not count as pending.

**Scripts and checks** (administrators): **Scripts** tab of a host, or page of a group. A script before and a script after the patch, and what must answer afterwards: service, port or web page.

**Containers**: tick **This machine has Docker** when adding the host (or later, in the **Containers** tab). If Docker or Compose is missing, the tab says what was looked for and how to fix it. To update them without intervention, tick **Also update containers** in the policy.

### 5. Get notified and monitor

- **Settings → Notifications**: e-mail, Discord, Telegram, ntfy, Gotify or webhook, with a choice of events and a test button. Tick **Weekly summary** to get the state of the fleet once a week.
- **Integrations**: Zabbix (7.0 LTS or 8.0 template to import, token to create), GitHub (projects to follow) and Portainer (address and API key; its stacks then appear in the host's **Containers** tab), and Homepage (block to paste into `services.yaml`).
- **Maintenance**, on a host's page: turns its alerts off for 1 h, 4 h, until tomorrow or 7 days.

### 6. Check

- **Dashboard**: fleet status, pending updates and their trend, latest tasks, open alerts.
- **Tasks**: patches, scans, containers and reboots, with steps and a live log while they run.
- **Logs**: application log and audit of actions.

### 7. Update Homeostat

The version next to the logo tells you when a new one is out. Click it to see what's new and the command to copy; Homeostat can also send you a notification (**New version on GitHub** event). Make a backup, then update the server first, and the agents if the notes ask for it.

| Installation | Server update |
|---|---|
| Debian package | Download the new package into an empty folder and run `apt install` again, as for the installation |
| Docker | `git pull && docker compose up -d --build` |

Agents, from 0.3.10 onwards: **Update agent** button on the host page, or for several hosts from the **Hosts** page. If the new one cannot reach the server, the old one comes back by itself. An older agent has to be updated once with the installation command (**Re-enrol**).

Restoring a backup and troubleshooting: [`docs/TECHNICAL.md`, § 19](docs/TECHNICAL.md#19-operations-backup-updating-troubleshooting).

### Uninstall

Server, or agent on a Debian host:

```bash
sudo apt purge homeostat-server
```

```bash
sudo apt purge homeostat-agent
```

Windows agent (PowerShell as administrator):

```powershell
& "$env:ProgramFiles\Homeostat\homeostat-agent.exe" service uninstall
```

Deleting a host in the interface revokes its certificate immediately.

## Development

Prerequisites and how a version is released: [`docs/TECHNICAL.md`, § 18](docs/TECHNICAL.md#18-build-ci-and-releases).

```bash
cargo test --workspace
```

```bash
cargo run -p homeostat-server -- --config dev.toml run
```

```bash
bash packaging/build-release.sh   # debs + agents (Linux/Windows) in dist/
```

## License

All rights reserved: the code can be read, and the official releases can be used free of charge on your own machines. See [`LICENSE`](LICENSE).

---
---

<a id="francais"></a>

# Homeostat (français)

[English](#homeostat) · **Français**

> 🤖 **Cette application est faite à 100 % par Claude, en Rust.** Code, tests, interface et documentation.

Gestion centralisée des mises à jour pour parcs **Debian** (amd64 et Raspberry Pi arm64) et **Windows**.

![Dashboard Homeostat (parc de démonstration)](docs/images/dashboard-fr.png)

<sub>Dashboard sur un parc de démonstration fictif : 12 hosts Debian et Windows.</sub>

- Agents légers (binaire unique) qui remontent **paquets / applications installées** et **mises à jour disponibles** (apt, Windows Update, winget)
- Patch **automatique** (toutes les 5 min, 30 min, 1 h ou 1 jour, tout ou sécurité seulement), **planifié** (jours + heure + fuseau) ou **manuel**, par **host** ou **groupe**
- **Conteneurs Docker Compose** : nouvelles images détectées, mise à jour, retour à l'ancienne si la nouvelle ne démarre pas
- **Agents mis à jour depuis l'interface**, un host d'abord, puis les autres ; l'ancien agent revient si le nouveau ne joint pas le serveur
- Interface web (port **7272**) : tableau de bord, hosts, planification, alertes, recherche globale (`Ctrl K`), thème clair ou sombre, en français, anglais ou espagnol
- **Journal en direct** des patchs : étape, avancement, sortie d'apt ou de winget
- Canal agents **mTLS** (port **7171**) avec CA interne et enrôlement par jeton à usage unique
- Authentification **locale**, **LDAP / Active Directory**, **OIDC**, avec **double authentification** par application
- **Groupes d'utilisateurs** : lecture ou modification par rubrique, sur tout le parc ou certains groupes de hosts
- **Sauvegarde chiffrée** quotidienne et restauration depuis l'interface
- Déploiement **Docker** ou **paquet `.deb` natif** (le service se crée tout seul)
- Journaux fichiers à rotation, audit complet, sortie de chaque patch
- **Notifications** : e-mail, Discord, Telegram, ntfy, Gotify, webhook, avec un **résumé hebdomadaire** facultatif
- **Failles (CVE)** corrigées par chaque mise à jour, avec celles déjà exploitées (facultatif, désactivé par défaut) ; **dépôts apt** de chaque machine et leur état
- **Scripts** avant et après un patch, puis **vérification** facultative des services, ports et pages web
- **Fin de support** de Debian et de Windows, et **santé des disques** (SMART)
- **Mode maintenance** : aucune alerte pour une machine pendant qu'on y travaille
- **Export CSV** des hosts
- **Widget [Homepage](https://gethomepage.dev)** : machines avec des MAJ de sécurité, des MAJ, un redémarrage à faire ou un problème, et la liste de celles à traiter
- Modèles **Zabbix** 7.0 LTS et 8.0, en français, anglais ou espagnol, serveur natif ou en conteneur
- **Portainer** : met à jour les stacks qu'il a déployées depuis Git, avec retour à l'ancienne image en cas d'échec
- **GitHub** : signale les versions publiées et pas encore dans apt, sans rien installer

📘 **Toute la documentation technique : [`docs/TECHNIQUE.md`](docs/TECHNIQUE.md)** · **Nouveautés par version : [`CHANGELOG.fr.md`](CHANGELOG.fr.md)**

---

## Installation

### 0. Avant de commencer

| Besoin | Détail |
|---|---|
| Machine serveur | Debian 13 (paquet natif) **ou** n'importe quel hôte Docker, amd64 |
| Nom joignable | Un nom DNS ou une IP **par lequel les agents joindront le serveur** (ex. `homeostat.lab.lan`). Il est inscrit dans le certificat présenté aux agents. |
| Pare-feu | **7272/tcp** depuis les postes d'admin (interface web) · **7171/tcp** depuis tous les hosts gérés (agents) |
| Accès aux dépôts | Chaque host télécharge ses MAJ depuis ses sources habituelles (miroirs Debian, Windows Update / WSUS, winget). Le serveur ne relaie pas les paquets. |

**Prérequis à installer**

| Où | Ce qu'il faut |
|---|---|
| Serveur, paquet natif | Debian 13 amd64 avec `systemd`, plus `curl`, `sudo` et `ca-certificates` |
| Serveur, Docker | `git`, et Docker avec son module Compose (`docker compose version` doit répondre) |
| Host Debian | `systemd`, plus `curl` et `ca-certificates` (et `sudo` si l'on n'installe pas en `root`) |
| Host Windows | Rien à installer : Windows PowerShell 5.1 est fourni avec Windows 10, 11 et Server 2016 ou plus récent. `winget` est facultatif, pour les applications tierces |

Une Debian minimale n'a pas `curl` ni, si un mot de passe root a été choisi à l'installation, `sudo`. En `root` (`su -`), sur le serveur et sur chaque host Debian :

```bash
apt update && apt install -y curl sudo ca-certificates
```

Ensuite, rester en `root`, ou donner à son compte le droit d'utiliser `sudo` (se déconnecter puis se reconnecter après) :

```bash
/usr/sbin/usermod -aG sudo <votre-compte>
```

Le reste vient avec les paquets : ni base de données, ni serveur web, ni environnement d'exécution à installer.

Tous les fichiers sont sur la page [Releases](https://github.com/Dii4s/Homeostat/releases).

### 1. Installer le serveur : choisir **A** ou **B**

#### A. Docker (le plus simple)

1. Récupérer le projet :

```bash
git clone https://github.com/Dii4s/Homeostat.git && cd Homeostat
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
curl -fsSL https://api.github.com/repos/Dii4s/Homeostat/releases/latest | grep -o 'https://[^"]*/homeostat-server_[^"]*_amd64\.deb' | xargs curl -fLO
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
4. **Langue**, en bas du menu : français, anglais ou espagnol, pour toute l'application.
5. **Mon compte** (nom en bas du menu) : activer la double authentification et garder les codes de secours.
6. **Paramètres → Sauvegarde** : choisir un mot de passe et activer la sauvegarde quotidienne. Vers un partage réseau, le monter **avant** de régler le dossier.
7. Optionnel : **Utilisateurs** pour créer d'autres comptes ; LDAP/AD et OIDC se configurent dans `server.toml` (voir [`docs/TECHNIQUE.md`](docs/TECHNIQUE.md)).

### 3. Ajouter les machines

**Hosts → Ajouter un host** → nom, **Debian** ou **Windows**, groupe éventuel. L'interface affiche une commande prête à copier, avec un jeton à usage unique valable 24 h.

| Système | Où lancer la commande |
|---|---|
| Debian 12 ou 13, Raspberry Pi OS 64 bits | Terminal sur la machine, en `root` ou avec un compte `sudo` |
| Windows | **PowerShell en tant qu'administrateur** |

La commande vérifie l'empreinte du serveur, installe l'agent en service (`homeostat-agent` sous Debian, `HomeostatAgent` sous Windows) et l'enrôle. Le host passe **En ligne** en moins d'une minute, avec son inventaire : paquets, applications, MAJ disponibles.

Le serveur ne donne les fichiers d'installation que pendant qu'un host attend son agent, et 30 minutes après son enrôlement. Si une ancienne commande répond `404`, en prendre une nouvelle avec **Réenrôler**, sur la fiche du host.

### 4. Définir quand patcher

**Planification** (politique globale), ou fiche d'un **groupe** / d'un **host**. La plus précise l'emporte : host > groupe > global.

| Mode | Effet |
|---|---|
| Manuel | Rien d'automatique : bouton **Patcher** sur le host, le groupe, ou en masse |
| Automatique | Vérification toutes les 5 min, 30 min, 1 h ou 1 jour ; ce qui est trouvé est installé aussitôt |
| Planifié | Jours + heure + fuseau (ex. lun–ven 03:00 Europe/Paris) |

Réglages associés : sécurité seulement ou tout, redémarrage (jamais / si requis / toujours), sources (apt, Windows Update, winget), exclusions (`linux-image-*`, `Mozilla.Firefox`…).

**Groupes** : une couleur au choix dans la palette, ou réglée à la souris, *Ajouter des hosts* depuis le groupe, ou *Changer de groupe* sur une sélection de hosts. Un host suit la politique de son groupe : l'interface prévient si elle change.

**Bannir des mises à jour** : dans la même politique (donc héritée global > groupe > host), cochez les catégories à ne jamais installer : bêta / pré-versions, préversions Windows, pilotes (coché par défaut), versions majeures, noyau Linux, backports / testing. Pour une MAJ précise sur un seul host : onglet **Mises à jour** → **Bannir** (réversible avec **Autoriser**). Les MAJ bannies restent affichées avec la raison, ne sont jamais installées (même sélectionnées) et ne comptent pas dans « MAJ en attente ».

**Scripts et vérifications** (administrateurs) : onglet **Scripts** d'un host, ou page d'un groupe. Un script avant et un script après le patch, et ce qui doit répondre ensuite : service, port ou page web.

**Conteneurs** : cocher **Cette machine a Docker** en ajoutant le host (ou plus tard, onglet **Conteneurs**). Si Docker ou Compose manque, l'onglet dit ce qui a été cherché et comment corriger. Pour les mettre à jour sans intervention, cocher **Mettre aussi à jour les conteneurs** dans la politique.

### 5. Être prévenu et superviser

- **Paramètres → Notifications** : e-mail, Discord, Telegram, ntfy, Gotify ou webhook, avec choix des événements et bouton d'essai. Cocher **Résumé hebdomadaire** pour recevoir l'état du parc une fois par semaine.
- **Intégrations** : Zabbix (modèle 7.0 LTS ou 8.0 à importer, jeton à créer), GitHub (projets à suivre) et Portainer (adresse et clé API ; ses stacks apparaissent ensuite dans l'onglet **Conteneurs** du host), et Homepage (bloc à coller dans `services.yaml`).
- **Maintenance**, sur la page d'un host : coupe ses alertes pendant 1 h, 4 h, jusqu'au lendemain ou 7 jours.

### 6. Vérifier

- **Dashboard** : état du parc, MAJ en attente et leur évolution, dernières tâches, alertes ouvertes.
- **Tâches** : patchs, scans, conteneurs et redémarrages, avec étapes et journal en direct pendant l'exécution.
- **Journaux** : journal applicatif et audit des actions.

### 7. Mettre à jour Homeostat

La version à côté du logo dit quand une nouvelle est sortie. Un clic montre les nouveautés et la commande à copier ; Homeostat peut aussi envoyer une notification (événement **Nouvelle version sur GitHub**). Faire une sauvegarde, puis le serveur d'abord, et les agents si les notes le demandent.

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

## Licence

Droits réservés : le code peut être lu, et les versions officielles utilisées gratuitement sur ses propres machines. Voir [`LICENSE`](LICENSE).
