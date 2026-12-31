# Homeostat — documentation technique

🇬🇧 [In English](TECHNICAL.md)

> Référence unique du projet : architecture, protocole, sécurité, données, déploiement,
> exploitation et feuille de route. Tenue à jour à chaque évolution.

---

## Sommaire

1. [Objectif et périmètre](#1-objectif-et-périmètre)
2. [Architecture](#2-architecture)
3. [Arborescence du dépôt](#3-arborescence-du-dépôt)
4. [Ports et flux réseau](#4-ports-et-flux-réseau)
5. [Sécurité : PKI, enrôlement, mTLS](#5-sécurité--pki-enrôlement-mtls)
6. [Protocole agent ↔ serveur (7171)](#6-protocole-agent--serveur-7171)
7. [Agents : Debian et Windows](#7-agents--debian-et-windows)
8. [Politiques de mise à jour et planification](#8-politiques-de-mise-à-jour-et-planification)
9. [Jobs : cycle de vie](#9-jobs--cycle-de-vie)
10. [Interface web et API REST (7272)](#10-interface-web-et-api-rest-7272)
11. [Authentification : local, LDAP/AD, OIDC](#11-authentification--local-ldapad-oidc)
12. [Journalisation et audit](#12-journalisation-et-audit)
13. [Modèle de données (SQLite)](#13-modèle-de-données-sqlite)
14. [Configuration du serveur](#14-configuration-du-serveur)
15. [Déploiement : paquet Debian natif](#15-déploiement--paquet-debian-natif)
16. [Déploiement : Docker](#16-déploiement--docker)
17. [Installation des agents](#17-installation-des-agents)
18. [Build, CI et releases](#18-build-ci-et-releases)
19. [Exploitation : sauvegarde, mise à jour, dépannage](#19-exploitation--sauvegarde-mise-à-jour-dépannage)
20. [Limites connues et feuille de route](#20-limites-connues-et-feuille-de-route)

---

## 1. Objectif et périmètre

Homeostat centralise l'**inventaire logiciel** et l'**application des mises à jour** d'un parc
**Debian 13** (amd64 et arm64, dont Raspberry Pi) et **Windows** (10/11/Server 2016+).

| Fonction | Détail |
|---|---|
| Inventaire | Paquets dpkg (Debian), applications du registre *Uninstall* (Windows), OS, noyau, processeur, mémoire, IP, redémarrage requis |
| Détection des MAJ | `apt` (Debian, distinction sécurité), Windows Update (API WUA, KB, sévérité MSRC), `winget` (applications tierces Windows) |
| Application | Automatique (vérification toutes les 5 min, 30 min, 1 h ou 1 jour, installation aussitôt), planifiée (jours + heure + fuseau) ou manuelle, par **host** ou **groupe de hosts** |
| Ciblage | Portée *toutes* / *sécurité uniquement*, filtre par source, exclusions avec joker, sélection manuelle de MAJ |
| Conteneurs | Projets **Docker Compose**, sur les hosts où l'option est cochée : nouvelles images, mise à jour, retour à l'ancienne image si la nouvelle ne démarre pas |
| Bannissement | Catégories bannies héritées global > groupe > host (bêta, préversions Windows, pilotes, versions majeures, noyau, backports) + bannissement d'une MAJ précise par host, réversible |
| Redémarrage | Jamais / si nécessaire / toujours, après patch |
| Interface | Dashboard, Hosts (ajout Debian/Windows, applications installées, MAJ, historique), Groupes, Logiciels (inventaire transverse), Tâches, Planification, Alertes, Journaux, Utilisateurs, Intégrations, Paramètres |
| Sécurité | mTLS agent ↔ serveur avec CA interne, jetons d'enrôlement à usage unique, empreinte épinglée, rôles et groupes d'utilisateurs avec droits par rubrique, double authentification (TOTP), CSRF, audit |
| Sauvegarde | Fichier chiffré quotidien (base, PKI, configuration), restauration depuis l'interface ou en ligne de commande |
| Auth UI | Comptes locaux (argon2), LDAP / Active Directory, OIDC (Authentik, Keycloak, Entra ID…) |
| Déploiement | Image Docker **ou** paquet `.deb` natif qui crée le service automatiquement |
| Journaux | stdout + fichiers à rotation quotidienne (serveur et agents), audit en base, sortie complète de chaque job |
| Notifications | E-mail (SMTP), Discord, Telegram, ntfy, Gotify et webhook JSON (Slack, Mattermost, Teams Workflows, n8n…), avec choix des événements pour chacun |
| Supervision | Modèles **Zabbix** 7.0 LTS et 8.0, en trois langues, pour un serveur natif ou en conteneur ; widget **Homepage** |
| Intégrations | **GitHub** : versions publiées et pas encore dans apt, signalées sans rien installer. **Portainer** : mise à jour des stacks qu'il a déployées depuis Git |

**Ce que Homeostat n'est pas** : un miroir de paquets (les agents téléchargent depuis leurs
sources habituelles : dépôts Debian, Windows Update/WSUS, winget), ni un outil de déploiement
de logiciels nouveaux.

---

## 2. Architecture

```
                         ┌───────────────────────────── Serveur Homeostat (Rust, binaire unique) ─────────────────────────────┐
  Navigateur ──HTTPS────▶│ :7272  UI (SPA embarquée) + API REST /api/*  ── auth (session cookie + CSRF), RBAC                     │
  (admin/opérateur)      │                                                                                                       │
                         │ Planificateur (30 s) ── politiques global > groupe > host ──▶ création de jobs                       │
                         │                                                                                                       │
                         │ SQLite (WAL)  ── hosts, paquets, MAJ, jobs, politiques, utilisateurs, sessions, audit                 │
                         │                                                                                                       │
  Agents ─────mTLS──────▶│ :7171  API agents /api/v1/*  (long-poll, inventaire, résultats)  + /install.sh /install.ps1 /downloads │
                         │        CA interne (rcgen) : signe les CSR des agents                                                 │
                         └───────────────────────────────────────────────────────────────────────────────────────────────────────┘
        ▲                                   ▲
        │ long-poll GET /api/v1/poll        │ POST /api/v1/inventory, /jobs/{id}/start|result
 ┌──────┴───────────────┐          ┌────────┴──────────────┐
 │ Agent Debian (root)  │          │ Agent Windows (SYSTEM)│
 │ systemd              │          │ service Windows       │
 │ apt / dpkg           │          │ WUA (COM via PS) +    │
 │                      │          │ winget + registre     │
 └──────────────────────┘          └───────────────────────┘
```

### « Pull » ou « push » ?

Les deux, sans ouvrir de port sur les machines gérées :

* **Push logique** : l'agent maintient en permanence une requête **long-poll** (`GET /api/v1/poll?wait=50`)
  vers le serveur. Dès qu'un job est créé (clic dans l'UI, créneau planifié, mode automatique),
  le serveur réveille la requête en attente (`tokio::sync::Notify`) : le job part **immédiatement**
  (latence < 1 s), même derrière NAT/pare-feu sortant.
* **Pull** : l'agent **scanne périodiquement** (intervalle défini par la politique, 60 min par défaut)
  et remonte l'inventaire + les MAJ disponibles. C'est ce scan qui fait « tomber » les nouvelles MAJ
  dans la console et déclenche le mode **automatique**.

Les agents n'écoutent sur aucun port : seul le serveur expose 7171 et 7272.

### Choix techniques

| Composant | Choix | Raison |
|---|---|---|
| Langage | **Rust** (édition 2021) | Binaires statiques sans runtime, mémoire sûre, même code pour Debian et Windows |
| HTTP | axum 0.8 + hyper 1 + boucle d'acceptation maison | Accès au certificat client TLS par connexion (identification de l'agent) |
| TLS | rustls 0.23 + fournisseur **ring** | Pas d'OpenSSL, pas de cmake, cross-compilation Windows triviale |
| PKI | rcgen 0.13 | CA, certificats serveur, signature des CSR agents |
| Base | SQLite (sqlx, WAL, migrations embarquées) | Zéro dépendance externe ; suffisant pour plusieurs milliers d'hôtes |
| UI | HTML/CSS/JS vanilla, embarqués dans le binaire (rust-embed) | Pas de chaîne de build Node, CSP stricte (`script-src 'self'`) |
| Windows Update | API WUA (COM) via scripts PowerShell embarqués | API officielle, robuste, indépendante de la langue (GUID de catégories) |
| Service Windows | crate `windows-service` | Service natif avec redémarrage automatique en cas d'échec |

---

## 3. Arborescence du dépôt

```
homeostat/
├── Cargo.toml                    # workspace + profil release (LTO, strip)
├── crates/
│   ├── common/                   # types du protocole partagés (serde)
│   ├── server/
│   │   ├── migrations/           # schéma SQLite (sqlx migrate, embarqué)
│   │   ├── ui/                   # SPA : index.html, app.js, theme.js, style.css, icons.svg, fonts/
│   │   └── src/
│   │       ├── main.rs           # CLI (run, info, backup, restore, reset-password, reset-mfa, sample-config, healthcheck)
│   │       ├── config.rs         # config TOML + surcharges d'environnement
│   │       ├── pki.rs            # CA, certificats 7171 / 7272, signature CSR
│   │       ├── access.rs         # rubriques, droits par groupe d'utilisateurs
│   │       ├── addresses.rs      # adresses de secours données aux agents
│   │       ├── vault.rs          # chiffrement des secrets gardés en base
│   │       ├── backup/           # sauvegarde chiffrée (.hbk), rotation, restauration
│   │       ├── tlsserve.rs       # accept loop HTTP(S), injection du cert client
│   │       ├── agent_api.rs      # API 7171 (enrôlement, long-poll, inventaire, résultats)
│   │       ├── scripts.rs        # install.sh / install.ps1 / downloads / commandes d'installation
│   │       ├── policy.rs         # politiques, héritage, calcul des créneaux, création de jobs
│   │       ├── i18n.rs           # langues : traduction des réponses, notifications et scripts
│   │       ├── live.rs           # journal des patchs en cours (mémoire, versé en base chaque tick)
│   │       ├── alerts.rs         # alertes déduites de l'état des hosts
│   │       ├── scheduler.rs      # boucle 30 s : automatique, planifié, expiration, purge
│   │       ├── containers.rs     # conteneurs : inventaire, éligibilité, création des jobs
│   │       ├── notify.rs         # événements, webhook de server.toml
│   │       ├── contacts.rs       # notifications : e-mail, Discord, Telegram, ntfy, Gotify, webhook
│   │       ├── monitoring.rs     # /api/monitoring, /api/homepage et modèles Zabbix
│   │       ├── maintenance.rs    # mode maintenance d'un host
│   │       ├── weekly.rs         # résumé hebdomadaire
│   │       ├── hooks.rs          # scripts d'un patch, services à vérifier
│   │       ├── smart.rs          # santé des disques : verdict, notification
│   │       ├── support.rs        # fin de support des systèmes
│   │       ├── cve.rs            # failles corrigées par chaque MAJ
│   │       ├── integrations/     # services interrogés par le serveur : github.rs, portainer/
│   │       ├── logging.rs        # tracing stdout + fichiers à rotation
│   │       └── web/              # API REST UI : auth.rs (local/LDAP/OIDC), mfa.rs, api.rs, console.rs, users.rs
│   └── agent/
│       └── src/
│           ├── main.rs           # CLI (run, enroll, inventory, status, check, service …)
│           ├── runner.rs         # long-poll, scans périodiques, exécution séquentielle des jobs
│           ├── live.rs           # étape, avancement et journal envoyés pendant un patch
│           ├── client.rs         # client HTTP mTLS + enrôlement
│           ├── servers.rs        # adresses du serveur : principale, secours, retour
│           ├── tls.rs            # vérificateur à CA épinglée
│           ├── linux.rs          # dpkg/apt
│           ├── docker.rs         # conteneurs Docker Compose
│           ├── repos.rs          # dépôts apt et leur état
│           ├── hooks.rs          # scripts avant et après patch, vérification des services
│           ├── smart.rs          # état des disques physiques
│           ├── windows.rs        # WUA + winget + registre
│           ├── winget_parse.rs   # parseur de la sortie winget (en-têtes localisés)
│           ├── service.rs        # service Windows
│           ├── update.rs         # mise à jour de l'agent par lui-même, retour à l'ancien
│           └── scripts/          # wu_scan.ps1, wu_install.ps1, physical_disks.ps1 (embarqués)
├── packaging/
│   ├── server.toml.example       # configuration commentée (installée en /etc/homeostat/server.toml)
│   ├── debian/                   # unités systemd + scripts mainteneur (postinst…)
│   ├── scripts/                  # install-agent.sh / install-agent.ps1 (servis par le serveur)
│   ├── i18n/                     # contrôle des traductions (CI)
│   ├── tests/                    # essais réels de l'agent sous Windows et sous Linux (CI)
│   ├── zabbix/                   # modèles 7.0 et 8.0 en fr/en/es, produits par generate.py
│   ├── build-agents.sh           # agents de toutes les architectures (aussi pour le Dockerfile)
│   └── build-release.sh          # construit dist/ (debs + agents)
├── Dockerfile, docker-compose.yml
├── rust-toolchain.toml          # version de Rust fixée
├── README.md                     # installation (anglais puis français)
├── CHANGELOG.md, CHANGELOG.fr.md # notes de version, reprises dans les Releases
├── .github/workflows/            # ci.yml (tests, clippy, cross Windows), docker.yml (image, non publiée), release.yml (debs, GitHub Release)
└── docs/                         # TECHNIQUE.md (ce document), TECHNICAL.md (en anglais)
```

---

## 4. Ports et flux réseau

| Port | Sens | Protocole | Usage |
|---|---|---|---|
| **7272/tcp** | navigateur → serveur | HTTPS (auto-signé par défaut) ou HTTP derrière reverse proxy | Interface web + API REST + `/install.*` + `/downloads/*` quand ils servent (§ 5.2) |
| **7171/tcp** | agent → serveur | HTTPS **mTLS** (CA interne) | Enrôlement, long-poll, inventaire, résultats + scripts/binaires d'installation |
| sortant agents | agent → Internet/WSUS | selon OS | dépôts Debian, Windows Update / WSUS, sources winget, registres d'images Docker |
| sortant serveur (optionnel) | serveur → IdP / annuaire / messageries | HTTPS / LDAP(S) / SMTP | OIDC, LDAP, notifications |
| sortant serveur (optionnel) | serveur → `api.github.com` | HTTPS | intégration GitHub, une demande par projet et par jour, et une pour Homeostat |
| sortant serveur (optionnel) | serveur → Portainer | HTTPS (9443 par défaut) | intégration Portainer : relevé toutes les 5 min, redéploiements |
| supervision (optionnel) | Zabbix, Homepage → serveur | HTTPS sur 7272 | `GET /api/monitoring`, `GET /api/homepage` |

Règles de pare-feu minimales : autoriser **7171** depuis les réseaux des agents, **7272** depuis
les postes d'administration. Aucun port entrant sur les agents.

---

## 5. Sécurité : PKI, enrôlement, mTLS

### 5.1 PKI interne (générée au premier démarrage, `<data_dir>/pki/`)

| Fichier | Rôle |
|---|---|
| `ca.crt` / `ca.key` (0600) | CA « Homeostat Internal CA », ECDSA P-256, 20 ans, `pathLen=0` |
| `server.crt` / `server.key` | Certificat du port 7171 signé par la CA, EKU `serverAuth`, SAN = `public_host` + `extra_sans` + hostname + `localhost`/`127.0.0.1`. **Réémis automatiquement** si la liste des SAN change, **en conservant la clé** (l'épinglage des scripts reste valide). |
| `web.crt` / `web.key` | Certificat auto-signé de l'UI 7272 (mode `tls = "self-signed"`) |
| `server.sans` | Liste des SAN du certificat 7171 courant |
| `secrets.key` (0600) | Clé des secrets chiffrés en base (double authentification, mot de passe des sauvegardes). Perdue, ils sont illisibles : `reset-mfa`, puis nouveau mot de passe de sauvegarde |

L'**empreinte de la CA** (`sha256:<hex>`) est affichée dans *Paramètres* et dans chaque commande
d'installation : `homeostat-server info` l'affiche aussi en CLI.

### 5.2 Enrôlement d'un agent

1. Un opérateur crée le host dans l'UI (**Hosts → Ajouter**, nom + **Debian/Windows** + groupe).
   Le serveur génère un **jeton aléatoire 192 bits**, n'en stocke que le **SHA-256**, valable
   `enroll_token_hours` (24 h par défaut), **à usage unique**.
2. L'UI affiche une commande prête à copier :
   * **Debian** : `curl -k --pinnedpubkey 'sha256//<clé publique 7171>' https://srv:7171/install.sh | $([ $(id -u) = 0 ] || echo sudo) bash -s -- …` (`sudo` seulement si l'on n'est pas root)
     → `curl` refuse la connexion si la clé publique du serveur ne correspond pas (anti-MITM
     sans CA publique).
   * **Windows** : PowerShell (admin) qui installe un `ServerCertificateValidationCallback`
     comparant le **SHA-256 du certificat 7171** avant de télécharger `install.ps1` et l'agent.
3. L'agent :
   1. récupère `GET /api/v1/ca`, calcule son empreinte et la **compare à `--ca-fingerprint`**
      (échec = arrêt immédiat « possible interception ») ;
   2. génère **localement** sa paire de clés ECDSA P-256 (la clé privée ne quitte jamais l'hôte) ;
   3. envoie une **CSR** + le jeton + son OS à `POST /api/v1/enroll` en TLS vérifié contre la CA épinglée ;
4. Le serveur vérifie le jeton (hash, expiration) et que **l'OS déclaré dans l'UI correspond**,
   signe la CSR (CN = **UUID du host**, EKU `clientAuth`, validité `cert_days`), enregistre
   l'**empreinte du certificat** et invalide le jeton **de façon atomique** (`UPDATE … WHERE
   enroll_token_hash = ?` : deux enrôlements simultanés avec le même jeton ne peuvent pas réussir).
   Un premier **scan** est mis en file.
5. L'agent vérifie que la CA renvoyée est **identique à la CA épinglée**, puis écrit clé,
   certificat, CA et config **directement en 0600** (fichier temporaire + renommage atomique).

Protections de l'enrôlement (route non authentifiée) :

* corps limité à **64 Kio** (le reste de l'API agents : 64 Mio, après authentification mTLS) ;
* **10 jetons invalides / 15 min par IP** → blocage `429` pendant `lockout_minutes` (audit `enroll.locked`) ;
* le jeton est passé à l'agent par la variable **`HOMEOSTAT_ENROLL_TOKEN`** (scripts d'installation),
  donc absent de la liste des processus de l'agent.

Fichiers d'installation (`/install.*`, `/downloads/*`, `/api/v1/downloads`, ports 7171 et 7272) :
**404** sauf quand ils servent (`scripts::when_needed`).

* Ouverts à tous si un host a un jeton valide et non utilisé, puis 30 min après son enrôlement, pour
  finir ou relancer l'installation.
* `/downloads/*` toujours ouvert à un agent enrôlé, par son certificat (mise à jour de l'agent, § 7.5).
* Toujours ouverts à un administrateur connecté.

### 5.2 bis Renouvellement des certificats agents

* Validité par défaut **365 jours** (`agents.cert_days`, avertissement au démarrage au-delà de 825).
* Au **dernier tiers** de la validité, la réponse de long-poll porte `settings.renew_cert = true`.
  L'agent génère une **nouvelle clé** localement et appelle `POST /api/v1/renew` (authentifié par
  son certificat actuel).
* Le serveur enregistre le nouveau certificat et garde l'ancien dans `cert_fingerprint_prev` :
  les deux sont acceptés **jusqu'à la première requête avec le nouveau**, qui révoque l'ancien.
  Si la réponse est perdue, l'agent continue avec l'ancien et le serveur redemande le renouvellement.
* Côté agent, la nouvelle paire est écrite en `agent.key.new` puis `agent.crt.new` (marqueur de
  paire complète) avant renommage ; un arrêt à n'importe quel moment est rattrapé au démarrage.
  Le client mTLS est remplacé à chaud, sans redémarrage du service.

### 5.3 Authentification des requêtes agents

* Le port 7171 demande un certificat client (`WebPkiClientVerifier` avec
  `allow_unauthenticated` pour que `/enroll`, `/ca` et `/install.*` répondent avant l'enrôlement).
* Chaque requête de l'API agents exige un certificat client dont l'**empreinte SHA-256** correspond
  à un host `active` en base (certificat courant, ou précédent pendant un renouvellement).
  Un job ne peut être démarré/clôturé que par **son** host, et un résultat n'est accepté que pour
  un job encore `sent`/`running` (sinon `409`, que l'agent ne retente pas). **Supprimer un host révoque donc instantanément son agent** (403),
  sans CRL. Réenrôler (`Réenrôler` dans l'UI + `--force`) remplace l'empreinte.
* Côté agent, le vérificateur valide la chaîne vers la **seule CA épinglée** (pas les CA système).
  Par défaut (`relaxed_hostname_check = true`) un nom ne figurant pas dans les SAN est toléré,
  la chaîne et l'EKU `serverAuth` restant vérifiés (un certificat d'agent, `clientAuth`, ne
  peut pas usurper le serveur). Mettre `false` pour exiger la correspondance stricte du nom. L'IP de secours est
  dans le certificat, mais lue au démarrage du serveur : avec `false`, donner une IP fixe au serveur, ou le
  redémarrer après un changement d'IP.

### 5.3 bis Adresses du serveur : nom, puis IP

L'agent connaît une **adresse principale** (`public_host`) et des **adresses de secours**. Par défaut, le
secours est l'IP détectée du serveur ; dans un conteneur, elle ne peut pas l'être et la liste est vide. Elle se
règle dans **Paramètres → Canal agents** ; vide, seule l'adresse principale sert.

* Adresse injoignable (DNS, réseau, TLS) : l'agent essaie la suivante **tout de suite**. Une réponse d'erreur
  HTTP du serveur ne change pas d'adresse.
* Toutes les 10 min, il réessaie l'adresse principale en arrière-plan et y revient dès qu'elle répond.
* Le serveur envoie la liste à chaque contact ; l'agent la garde sur le disque. L'adresse de son enrôlement
  reste toujours en dernier recours. La fiche du host, onglet *Réseau*, montre celle qui sert.
* Après une longue panne, l'agent espace ses essais jusqu'à 2 min : un host peut mettre ce temps à revenir.
* À l'ajout d'un host, la commande d'installation est proposée par le nom ou par l'IP.

**L'IP est aussi sûre que le nom** : sur 7171, l'agent ne se fie ni au DNS ni à une autorité publique, il
n'accepte qu'un certificat signé par la CA interne qu'il a épinglée. Le certificat de l'interface web (7272),
auto-signé ou public, n'entre pas en jeu. Demande un agent ≥ 0.3.4 ; un plus ancien garde son adresse unique.

### 5.4 Interface web

* Mots de passe locaux : **argon2id** (sel aléatoire). Politique : **≥ 12 caractères**, ne contient
  pas l'identifiant, ≥ 5 caractères distincts, liste de mots de passe courants refusée.
  Changer son mot de passe **déconnecte ses autres sessions** ; pour `admin`, supprime le fichier
  `initial-admin-password`.
* Session : jeton aléatoire 256 bits en cookie `__Host-homeostat_session` (`HttpOnly`, `Secure`,
  `SameSite=Lax`, `Path=/`, préfixe `__Host-` = non posable par un sous-domaine) ; seul son SHA-256
  est stocké. Durée maximale `session_hours`, **déconnexion après `session_idle_minutes`
  d'inactivité** (60 min). Les rafraîchissements automatiques de l'UI sans action de l'utilisateur
  depuis 1 min portent `X-Homeostat-Background: 1` et ne prolongent pas la session.
* **CSRF** : jeton de session renvoyé à la connexion, exigé dans `X-CSRF-Token` pour toute
  requête non-GET (comparaison en temps constant).
* **Anti-bruteforce** (en mémoire, fenêtre de 15 min, blocage `lockout_minutes`, réponse `429`) :
  `login_max_failures` (5) échecs par **compte + IP**, ×4 par **IP**, ×10 par **compte** toutes IP
  confondues (attaque distribuée). Audit `login.failed` / `login.locked`.
* **Anti-énumération** : un Argon2 factice est calculé pour un compte inexistant, même message et
  durée comparable ; délai aléatoire 300–700 ms sur échec.
* **Reverse proxy** : `X-Forwarded-For/-Proto/-Host` ne sont lus **que** si la connexion vient d'une
  adresse de `web.trusted_proxies` (IP ou CIDR). Sinon l'IP enregistrée est celle de la connexion
  (un client ne peut pas falsifier son IP dans l'audit ni contourner le blocage).
* En-têtes : CSP stricte (`script-src 'self'`, `object-src 'none'`, `base-uri 'none'`,
  `form-action 'self'`, `frame-ancestors 'none'`), **HSTS** (si TLS), `Permissions-Policy`,
  `Cross-Origin-Opener-Policy` / `-Resource-Policy: same-origin`, `X-Frame-Options: DENY`,
  `nosniff`, `Referrer-Policy: same-origin`, **`Cache-Control: no-store`** sur toute l'API.
  Toutes les valeurs dynamiques de l'UI sont échappées. Corps de requête API limité à 1 Mio.

### 5.4 bis Couche réseau (7171 et 7272)

* Poignée de main TLS : 15 s max ; **en-têtes HTTP : 20 s max** (anti-slowloris).
* Plafond de connexions simultanées : `web.max_connections` (1024) et `agents.max_connections`
  (20 000, un long-poll par agent) ; au-delà, connexion fermée immédiatement (avertissement journalisé).
* HTTP/2 : 64 flux simultanés par connexion.
* **Avertissements au démarrage** pour toute configuration à risque : LDAP sans TLS ou sans
  vérification de certificat, UI en HTTP sans proxy de confiance, cookies non `Secure`,
  `initial-admin-password` encore présent, certificats agents > 825 jours.

### 5.5 Droits

Les droits d'un compte sont la **somme** de ceux de son rôle et de ses groupes d'utilisateurs.

| Rôle | Droits |
|---|---|
| `admin` | Tout. Lui seul gère les groupes d'utilisateurs, les sauvegardes, l'obligation de double authentification, et lit le journal technique du serveur |
| `operator` | Lecture et modification de hosts, patchs, conteneurs, planification et alertes sur tout le parc ; lecture de l'audit |
| `viewer` | Lecture de ces cinq rubriques sur tout le parc |
| `custom` | Aucun : seulement ceux de ses groupes |

Un **groupe d'utilisateurs** (Utilisateurs → Groupes d'utilisateurs) donne, par rubrique, *aucun*, *lecture* ou
*lecture et modification*. Les cinq premières valent sur tout le parc ou sur certains **groupes de hosts** :

| Rubrique | La modification permet de |
|---|---|
| Hosts, groupes, logiciels | ajouter, enrôler, classer, annoter, supprimer |
| Tâches | scanner, patcher, réparer, redémarrer, annuler |
| Conteneurs | activer Docker sur un host, mettre à jour les conteneurs |
| Planification et bannissements | modifier les politiques, bannir ou autoriser une mise à jour |
| Alertes | marquer résolues |
| Audit | (lecture seulement) |
| Paramètres | notifications, adresses des agents, état des intégrations (les régler est réservé aux administrateurs) |
| Comptes | gérer les comptes ; jamais en donnant ni en touchant des droits que l'on n'a pas soi-même |

* Tout droit sur des hosts donne leur lecture. Un host hors du périmètre n'apparaît nulle part (listes, recherche,
  compteurs, alertes, logiciels) et répond 404 ou 403.
* Ce qui touche tout le parc (politique globale, création d'un groupe de hosts, host sans groupe) demande le droit
  sur **tout le parc**.
* Chaque requête relit les droits en base : un changement agit tout de suite, sans reconnexion.

---

## 6. Protocole agent ↔ serveur (7171)

Toutes les charges utiles sont en JSON ; les types sont définis dans `crates/common/src/lib.rs`
(`PROTOCOL_VERSION = 1`).

| Méthode | Chemin | Auth | Corps / réponse |
|---|---|---|---|
| GET | `/api/v1/ca` | aucune | PEM de la CA |
| POST | `/api/v1/enroll` | jeton | `EnrollRequest{token, hostname, os, csr_pem, agent_version}` → `EnrollResponse{host_id, cert_pem, ca_pem}` ; **409** `{error, code:"already_enrolled", host_id}` si le jeton a déjà servi |
| GET | `/api/v1/hello` | mTLS | 204 : certificat reconnu (essai d'un nouvel agent, § 7.5) |
| GET | `/api/v1/poll?wait=50&jobs=3,7` | mTLS | `PollResponse{jobs:[Job{id, kind, not_after?}], settings:{scan_interval_minutes, docker, servers[]}}` — bloque jusqu'à 55 s s'il n'y a rien. `jobs` (agent ≥ 0.3.2) : jobs reçus et pas terminés, voir § 9 |
| POST | `/api/v1/inventory` | mTLS | `Inventory{hostname, os, os_info, ip_addresses, packages[], updates[], reboot_required, agent_version, collected_at, warnings[], disks[]}` → 204 |
| POST | `/api/v1/jobs/{id}/start` | mTLS | 204, ou **409** si le job a été annulé entre-temps |
| POST | `/api/v1/jobs/{id}/progress` | mTLS | `JobProgress{at, text, step?, done, total}` → `ProgressAck{resync}` ; **409** si le job n'est plus en cours |
| POST | `/api/v1/jobs/{id}/result` | mTLS | `JobResult{outcome, output, applied[], failed[], reboot_required, rebooting}` → 204 |
| GET | `/install.sh`, `/install.ps1` | pendant une installation | scripts d'installation |
| GET | `/downloads/{fichier}` | mTLS, ou pendant une installation | binaires/paquets agents de `downloads_dir` |
| GET | `/api/v1/downloads` | pendant une installation | liste des fichiers disponibles |

Types de jobs (`JobKind`, sérialisé avec `"type"`) :

```json
{"type":"scan"}
{"type":"reboot"}
{"type":"upgrade","scope":"security","reboot":"if_required",
 "exclusions":["linux-image*","KB5034441"],"sources":["apt"],"only":[],
 "blocked":["prerelease","major"],"autoremove":false}
{"type":"containers","only":["app-web-1"],"exclusions":["docker:postgres*"],"cleanup":false}
{"type":"check","checks":[{"type":"service","name":"nginx"},{"type":"port","port":443},{"type":"web","url":"https://localhost/"}]}
{"type":"disk_tools"}
```

* `scope` : `all` | `security`
* `reboot` : `never` | `if_required` | `always`
* `exclusions` : exclusions de la politique **+ bannissements du host** ; correspondance insensible
  à la casse sur l'id, le nom ou un des KB ; `*` final = préfixe
* `sources` : `apt`, `windows_update`, `winget` (vide = toutes)
* `only` : liste explicite d'identifiants (ignore portée et sources, **pas** les bannissements)
* `blocked` : catégories bannies (voir 8.4), réévaluées par l'agent sur sa liste fraîche ; une MAJ
  bannie n'est jamais installée, même présente dans `only`. Le journal du job liste les MAJ écartées
  (`✗ bannie : nom (raison)`).
* `autoremove` : Debian, `apt-get autoremove` après un patch **réussi** (voir 7.2).
* `not_after` (sur `Job`) : fin de la fenêtre de maintenance d'un patch planifié ; sert à l'agent
  pour décider d'un redémarrage après la reprise d'un patch interrompu.

Champs ajoutés en 0.1.2 (tous optionnels, un agent ou serveur plus ancien les ignore) :
`Inventory.disks[{mount, total_bytes, free_bytes}]`, `AvailableUpdate.held` (paquet retenu par
`apt-mark hold`), `InstalledPackage.user` (application Windows installée pour un seul utilisateur).
En 0.1.3 : `Inventory.boot_time` et `Inventory.failed_units`.
En 0.3.0 : `Inventory.docker` (`DockerReport` : cause du problème, points vérifiés, conteneurs) et le
job `containers`, jamais envoyé à un agent plus ancien.
En 0.3.4 : `settings.servers` (adresses du serveur, voir 5.3 bis).
En 0.3.10 : `Inventory.self_update` et le job `agent{version, file, sha256}`, envoyé seulement à un agent qui l'annonce
(voir 7.5).
En 0.3.13 : `Inventory.hardware` (processeur, cœurs, threads, mémoire).
En 0.3.14 : `Inventory.repos` (dépôts apt), `Inventory.smart` (disques physiques), `Inventory.hooks` (l'agent sait lancer
des scripts et vérifier des services ; `false` : il refuse les scripts), `AvailableUpdate.repo` et `source_package`, les
champs `before` et `after` du job `upgrade`, et les jobs `check` et `disk_tools`. Un agent plus ancien ne reçoit ni scripts ni ces deux jobs.

**Journal en direct** (0.2.0) : pendant un patch, une réparation ou la reprise d'un patch, l'agent
envoie chaque seconde ce qui a changé. `text` remplace la fin du journal à partir de l'octet `at` ;
`step` vaut `refresh`, `download`, `install` ou `cleanup` ; `done`/`total` comptent les mises à jour.
Si le serveur n'a pas le début (il a redémarré), il répond `resync: true` et l'agent renvoie tout.
C'est un confort : le résultat final fait foi et contient toujours le journal complet.
Compatibilité : un serveur antérieur répond 404, l'agent cesse alors d'envoyer ; un agent antérieur
n'envoie rien, la page du patch le dit et affiche le journal à la fin.
Windows Update installe tout en un seul lot : son compteur reste à 0 jusqu'à la fin du lot. winget
compte application par application.

**Une seule attente active par host** : une nouvelle requête `/poll` d'un host congédie la
précédente, qui répond aussitôt avec une liste vide **sans prendre de job**. Sinon, après une
coupure de courant ou réseau, l'attente ouverte avant la coupure restait vivante côté serveur
jusqu'à 50 s : elle prenait le job suivant et l'écrivait sur une connexion morte, et le job restait
« envoyé » 10 min avant d'être remis en file. Un même job ne peut de toute façon partir qu'une fois
(`UPDATE … WHERE status = 'queued'`) et ne démarrer qu'une fois (`/start`).

Robustesse : l'agent relance le long-poll avec backoff exponentiel (5 s → 120 s) ; l'envoi d'un
résultat est réessayé 30 fois (backoff jusqu'à 5 min). Un job « envoyé » mais jamais démarré
(agent redémarré) est **remis en file** après 10 min.

---

## 7. Agents : Debian et Windows

### 7.1 Commun

* Binaire unique `homeostat-agent` (~6 Mo), sans dépendance.
* Commandes : `run`, `enroll --server --token --ca-fingerprint [--force]`, `inventory [--refresh]`
  (JSON local, sans serveur — utile au diagnostic), `status`, et sous Windows `service install|uninstall|start|stop`.
* Exécution **séquentielle** (verrou interne) des scans et jobs : jamais deux `apt`/WUA en parallèle.
* Après chaque patch : envoi du résultat **puis** nouveau scan et envoi de l'inventaire, puis
  redémarrage éventuel (60 s de délai pour laisser partir les messages).

| | Debian | Windows |
|---|---|---|
| Exécution | service systemd `homeostat-agent` (root) | service `HomeostatAgent` (LocalSystem), redémarrage auto sur échec |
| Config | `/etc/homeostat/agent.toml` | `C:\ProgramData\Homeostat\agent.toml` |
| Clé / certificats | `/var/lib/homeostat-agent/` (0700, clé 0600) | `C:\ProgramData\Homeostat\` (ACL SYSTEM + Administrateurs) |
| Journaux | `/var/log/homeostat-agent/*.log` (14 j) + `journalctl -u homeostat-agent` | `C:\ProgramData\Homeostat\logs\` (14 j) |

### 7.2 Debian (13 « Trixie » et 12, amd64 et arm64)

* **Inventaire** : `dpkg-query -W` (paquets `ii` et `hi`, version, architecture, mainteneur, page du projet
  si elle est sur GitHub, avec alors son dépôt d'après `apt-cache policy`), `/etc/os-release`,
  `/etc/debian_version`, noyau courant, processeur (`lscpu`), mémoire (`/proc/meminfo`), **espace disque** de `/`, `/boot` et `/var` (`df -P -B1`,
  un point de montage n'est listé qu'une fois).
* **MAJ disponibles** : `apt-get update` puis simulation `apt-get -s dist-upgrade`, analyse des
  lignes `Inst paquet [ancienne] (nouvelle origine [arch])`. **Sécurité** = origine contenant
  `security` (ex. `Debian-Security:13/stable-security`). Les nouvelles dépendances (sans
  version installée) ne sont pas listées : elles sont tirées automatiquement.
* **Dépôts** (agent ≥ 0.3.14) : ceux que déclarent `sources.list` et `sources.list.d`, tels qu'apt les lit
  (`apt-get update --print-uris`, `apt-get indextargets`), avec leur fichier. Un dépôt porte l'erreur d'apt s'il n'a pas répondu au
  dernier rafraîchissement. Le dépôt de chaque MAJ vient de `apt-cache policy`. Un mot de passe présent dans une adresse
  n'est jamais envoyé. Homeostat ne modifie aucun dépôt.
* **Paquets retenus** (`apt-mark hold`) : apt les écarte de sa simulation, ils disparaissaient donc
  de la liste. L'agent lit `apt-mark showhold` et, s'il y en a, refait une simulation avec
  `-o APT::Ignore-Hold=1` pour connaître leur nouvelle version. Ils remontent avec `held = true` :
  affichés « **retenu sur la machine** » (non éligibles, jamais installés, même sélectionnés). Pour les
  libérer : `apt-mark unhold <paquet>` sur la machine.
* **Application** :
  * aucune restriction → `apt-get dist-upgrade` ;
  * sinon → `apt-get install --only-upgrade <paquets éligibles>`.
  * Options : `DEBIAN_FRONTEND=noninteractive`, `--force-confdef --force-confold` (les fichiers de
    configuration modifiés localement sont conservés), `DPkg::Lock::Timeout=600` (attend
    `unattended-upgrades`), `NEEDRESTART_MODE=l`.
  * Avant chaque patch, si `dpkg --audit` n'est pas vide : `dpkg --configure -a` (installation
    précédente inachevée), même quand aucune MAJ n'est éligible.
  * apt et dpkg tournent dans une **unité systemd transitoire** `homeostat-patch-<job>`
    (`homeostat-patch-<job>-configure` pour `dpkg --configure -a`, `homeostat-repair-<job>` pour
    une réparation), hors du cgroup de l'agent :
    `systemd-run --unit=… --service-type=exec -p RemainAfterExit=yes
    -p StandardOutput=append:<data>/tmp/<unité>.log -p StandardError=append:<data>/tmp/<unité>.log`.
    * **Pas de `--pipe`** : avec un tube vers l'agent, la mort de l'agent fermait le lecteur et
      la première écriture suivante faisait échouer dpkg (« Sub-process /usr/bin/dpkg exited
      unexpectedly »). La sortie va dans un fichier, que l'agent lit à la fin (ou après un redémarrage).
    * **Pas de `--wait` ni de `--collect`** : l'agent suit l'unité par `systemctl show
      -p ActiveState,SubState,Result,ExecMainCode,ExecMainStatus` toutes les 2 s. `RemainAfterExit`
      garde l'unité après la fin pour lire son **vrai code de sortie** ; l'agent la retire ensuite
      (`systemctl stop` + `reset-failed`).
    * Une réponse illisible de `systemctl` (« Failed to connect to system scope bus », pendant une
      mise à jour du paquet systemd) ne vaut **pas** « terminée » ; une unité inconnue de systemd
      doit l'être **3 fois de suite** avant d'être considérée comme disparue (bilan établi alors
      d'après l'état dpkg seul).
    * Sans systemd (conteneur), exécution directe.
  * Bilan = **état dpkg réel avant/après** (`dpkg-query`), y compris quand apt échoue en cours de
    route : un paquet dépaqueté mais non configuré (`iU`, `iF`) n'est pas compté comme appliqué ;
    dépendances ajoutées et paquets supprimés sont listés dans le journal.
  * Un job n'est **réussi** que si toutes les MAJ éligibles sont appliquées **et** `dpkg --audit` est vide.
  * **Nettoyage** (option de politique `autoremove`, **désactivée par défaut**) : après un patch
    **réussi** uniquement, `apt-get autoremove` dans l'unité `homeostat-patch-<job>-autoremove`
    (anciens noyaux, dépendances devenues inutiles). Les paquets supprimés sont listés dans le job.
    Si `dpkg --audit` n'est plus vide ensuite, le job passe en échec ; un `autoremove` qui rend
    un code non nul est signalé dans le journal (AVERTISSEMENT) sans faire échouer le patch.
* **Rafraîchissement** : `apt-get update -o APT::Update::Error-Mode=any`. apt rend 0 même quand des
  dépôts échouent ; l'agent analyse aussi les messages finaux (`E:`, `W: Failed to fetch`,
  `W: Some index files failed…`). Les lignes `Err:` seules sont ignorées (essais de variantes
  d'index suivis d'un succès). En cas d'erreur : `Inventory.update_error` est renseigné, le serveur
  **garde la dernière liste connue**, affiche « liste non rafraîchie depuis le … » et passe le host
  en état `error` ; le scan est en échec et **aucun patch ne part** tant que la liste n'est pas fraîche.
  Même traitement si la simulation `apt-get -s dist-upgrade` échoue (dépendances cassées).
  L'inventaire envoyé juste après un patch est calculé **sans** `apt-get update`
  (`Inventory.refreshed = false`) : tant qu'une erreur de dépôts est en cours, il ne l'efface pas et
  ne remplace pas la liste ; seul un scan rafraîchi sans erreur lève l'alerte.
* **Message d'erreur** d'apt affiché dans le job et sur le host : les lignes `dpkg: error processing …`
  suivies de leur ligne de détail (elles **nomment le paquet** en cause), puis les lignes `E:` ;
  à défaut, les 3 dernières lignes de la sortie.
* **Redémarrage requis** : `/run/reboot-required`, ou noyau plus récent **de la même variante** dans `/boot`
  (`-amd64`, `-rpi-v8`, `-rpi-2712`… : Raspberry Pi OS installe un noyau par modèle), ou modules du noyau en
  cours remplacés par d'autres (`raspberrypi-kernel`, sans `vmlinuz`), ou paquet
  `linux-image-$(uname -r)` d'une autre version que celle du noyau en cours. Cette dernière est la
  **dernière** occurrence de `Debian <version>` dans `/proc/version` (la première est celle de gcc).
* **Décision de redémarrage** après un patch (`reboot_decision`) :
  * jamais si le patch est en échec ou si `dpkg --audit` n'est pas vide ;
  * `if_required` avec 0 MAJ appliquée : seulement sur besoin **explicite** (`/run/reboot-required`) ;
  * sinon selon la politique (`always` : si au moins une MAJ appliquée ou redémarrage requis).
* **Redémarrage** : `shutdown -r +1` (repli `systemctl reboot --when=+60`).
* **Réparation** (job `repair`, bouton **Réparer** du host) : d'abord un **aperçu**
  (`dpkg --audit`, état dpkg de chaque paquet, `apt-get -s -f install`) qui compte les paquets
  **à configurer** (états `U`/`F`/`W`/`t` et lignes `Conf` de la simulation), **à réinstaller**,
  à installer ou mettre à jour, et **à supprimer** ; puis **Appliquer cette réparation** depuis le
  job d'aperçu : `dpkg --configure -a` puis `apt-get -f install`. Le serveur transmet la liste des
  suppressions de l'aperçu (lue en base) ; si la réparation réelle devait supprimer d'autres
  paquets, l'agent refuse.
  * Paquets **à moitié installés** (`half-installed`, état `H`) ou marqués **réinstallation requise**
    (`reinst-required`, erreur `R`) : `dpkg --configure -a` ne sait pas les finir (« package … is
    not ready for configuration »). Ils sont ajoutés à la commande :
    `apt-get -f install --reinstall <paquets>` (aperçu compris).
  * Une réparation n'est **réussie** que si `dpkg --audit` est vide **et** `apt-get check` rend 0.
* **Agent arrêté pendant un job** : le job en cours est noté dans `<data>/current-job.json`, et
  l'état des paquets avant le patch + les MAJ visées dans `<data>/tmp/homeostat-patch-<job>.json`.
  Au démarrage suivant, avant tout autre job, l'agent **reprend** : il attend la fin des unités
  encore actives, lit leur journal et leur code de sortie, compare l'état dpkg à celui d'avant et
  rapporte le **bilan réel** — un patch terminé correctement pendant l'absence de l'agent est
  **réussi**. Le **redémarrage** suit alors la même règle qu'un patch normal (politique
  `if_required`/`always`, mémorisée dans `current-job.json`), à condition d'être encore **dans la
  fenêtre de maintenance** (`not_after` du job planifié ; pour un patch manuel, 4 h après son début) ;
  au-delà, il est seulement signalé, à lancer depuis la console.
  Réparation interrompue pendant `dpkg --configure -a` : `apt-get -f install` n'avait jamais été
  lancé ; l'agent **reprend la réparation** (mêmes suppressions validées, mémorisées dans
  `<data>/tmp/homeostat-repair-<job>.json`), puis vérifie `dpkg --audit` et `apt-get check`. Si le
  système reste incohérent : échec « réparation incomplète — relancez Réparer ». Si rien
  n'avait été lancé (arrêt pendant `apt-get update`) ou sans systemd, le job est **en échec**
  (« interrompu ») avec l'état `dpkg --audit`. Le marqueur n'est retiré qu'une fois le résultat
  envoyé : un nouvel arrêt pendant la reprise la relance.

### 7.3 Windows (10, 11, Server 2016 → 2025)

* **Inventaire** : registre `HKLM\…\Uninstall` (vues 64 et 32 bits), en excluant
  `SystemComponent=1` et les correctifs (`ParentKeyName`) ; OS depuis `CurrentVersion`
  (détection Windows 11 par numéro de build ≥ 22000) ; espace disque des volumes locaux
  (`Win32_LogicalDisk`, `DriveType=3`), processeurs (`Win32_Processor`) et mémoire (`Win32_OperatingSystem`).
* **Applications par utilisateur** : l'agent tourne en **SYSTEM** ; les applications installées
  dans le profil d'un utilisateur (`HKCU\…\Uninstall` : Teams, Zoom, VS Code « user setup »,
  Chrome sans droits admin…) sont invisibles de son winget. Elles sont lues dans les ruches
  **chargées** `HKEY_USERS\<SID>\Software\Microsoft\Windows\CurrentVersion\Uninstall`
  (utilisateurs dont la session est ouverte au moment du scan), marquées « utilisateur <compte> »
  dans l'onglet Applications, et l'inventaire porte l'avertissement « N application(s) installée(s)
  pour un seul utilisateur (…) : non mises à jour par Homeostat ». **Elles ne sont pas mises à
  jour** : les mettre à jour demanderait de lancer winget dans la session de l'utilisateur
  (décision reportée). Une session fermée = applications non listées.
* **Windows Update** : script `wu_scan.ps1` → `Microsoft.Update.Session` /
  `Search("IsInstalled=0 and IsHidden=0 and Type='Software'")`. Sécurité = catégorie
  *Security Updates*, *Critical Updates* ou *Definition Updates* (Defender) (**GUID**, donc indépendant de la langue) ou
  sévérité MSRC renseignée. Respecte la configuration WU de la machine (WSUS/GPO inclus).
* **Installation WU** : `wu_install.ps1` re-cherche, filtre par **UpdateID**, accepte les EULA,
  télécharge, installe, renvoie le code par MAJ (2 = OK, 3 = OK avec erreurs, 4 = échec, 5 = annulé)
  et l'indicateur `RebootRequired`.
* **winget** : localisé dans `C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*\winget.exe`
  (absent du PATH du compte SYSTEM). Détection via `winget upgrade --include-unknown`
  (parseur tolérant aux en-têtes localisés), application paquet par paquet :
  `winget upgrade --id <Id> --exact --silent --accept-package-agreements --accept-source-agreements`.
  Code `0x8A150109` = installé, redémarrage requis.
  *winget n'est pas supporté officiellement sur Windows Server 2019 et antérieurs : l'agent le signale
  en avertissement et continue avec Windows Update.*
* **Redémarrage requis** : clés `WindowsUpdate\Auto Update\RebootRequired` et
  `Component Based Servicing\RebootPending`, + retour WUA.
* **Redémarrage** : `shutdown.exe /r /t 60 /d p:2:17`.
* Les scripts PowerShell sont **embarqués dans le binaire**, écrits dans `ProgramData\Homeostat\tmp`
  avec BOM UTF-8, exécutés via Windows PowerShell 5.1 (`-ExecutionPolicy Bypass`), puis supprimés.

### 7.4 Conteneurs Docker Compose (Debian, agent ≥ 0.3.0)

Activé host par host : case **Cette machine a Docker** à l'ajout, ou onglet **Conteneurs** ensuite.
L'agent cherche alors, à chaque scan, la commande `docker`, la socket `/var/run/docker.sock`, le service
qui répond derrière et Docker Compose version 2. S'il en manque un, l'onglet montre ce qui a été cherché
et où, ce qui manque, les commandes pour corriger, et propose de désactiver la gestion Docker :

| Cause (`issue`) | Signification |
|---|---|
| `not_installed` | ni commande ni service |
| `stopped` | Docker installé, le service ne répond pas |
| `compose_missing` | Docker en marche, Compose 2 absent |
| `rootless` | seul un Docker lancé par un compte utilisateur a été trouvé |

Une alerte « Docker introuvable ou arrêté » s'ouvre et l'événement `host.docker_missing` part une fois.

**Détection** : l'empreinte de l'étiquette dans le registre est comparée à celle de l'image en service.
Les registres sont interrogés au plus une fois par heure (moins souvent au-delà de 10 images : ils
limitent les demandes), même si la fréquence de vérification est plus courte ; **Scanner** les interroge
tout de suite. Registre privé : l'agent utilise les identifiants de root (`sudo docker login …`).

Homeostat suit l'étiquette du fichier Compose et ne le modifie jamais : `postgres:16` reçoit les 16.x, pas
la 17. Ne sont pas mis à jour, avec la raison affichée : conteneurs lancés sans Compose, images
construites sur place ou fixées par empreinte, services arrêtés.

**Mise à jour**, service par service : `docker compose pull`, puis `docker compose up -d --no-deps`, chacun
dans son unité systemd (un redémarrage de l'agent ne l'interrompt pas, la mise à jour est reprise). Le
conteneur doit ensuite tenir 15 s sans redémarrer et, s'il a un contrôle de santé, le réussir (5 min max).
Sinon l'ancienne image, gardée sous `homeostat-precedent/<projet>-<service>`, est remise en service, le job
est en échec, et cette version est marquée **Refusée** : elle n'est plus proposée automatiquement, la
suivante le sera. Avec « Nettoyer après un patch réussi », l'image refusée est supprimée après le retour
arrière.

Les conteneurs en marche qui partagent le réseau d'un service (`network_mode: service:…`) sont notés avant
son remplacement, puis recréés, y compris après une coupure de la machine en pleine mise à jour. Si l'un
d'eux ne peut pas l'être, le job est en échec. Un conteneur dont le réseau a disparu, quelle qu'en soit la
cause, est marqué **À recréer** et ouvre une alerte critique avec la commande à lancer.

> Le retour arrière remet l'**image**, pas les **données** : une base migrée par la nouvelle version ne
> revient pas en arrière. Bannir les services concernés, ou les sauvegarder avant.

**Bannir** : bouton sur la ligne du conteneur, ou motif `docker:` dans les exclusions d'une politique, sur le
nom, le service ou l'image (`docker:postgres*`). La portée *sécurité uniquement* ne concerne pas les
conteneurs : un registre ne dit pas si une image corrige une faille.

---

### 7.5 Mise à jour de l'agent par lui-même (agent ≥ 0.3.10)

Job `agent`, lancé seulement à la demande. Le serveur donne la version, le fichier de `downloads_dir` et son SHA-256,
relus au moment de remettre le job.

1. L'agent en place attend la fin du job ou du scan en cours, télécharge le fichier sur 7171 et vérifie l'empreinte.
2. Il essaie le nouveau à côté : `--version`, puis `homeostat-agent check`, qui joint le serveur (`GET /api/v1/hello`)
   avec la configuration et le certificat de la machine. Un échec ici ne change rien.
3. Une copie de l'agent en place (`<données>/update/previous`) fait l'échange hors du service : unité systemd
   `homeostat-agent-update-<job>` sous Debian (`apt-get install` du `.deb`, ou binaire seul si le serveur n'a pas de
   `.deb`), processus détaché sous Windows (service arrêté, exe remplacé, service relancé).
4. Elle attend 120 s que le nouvel agent joigne le serveur. Sinon elle remet l'ancien exécutable et relance le service.
5. L'agent en service à la fin envoie le bilan, avec le journal de l'échange, puis efface `<données>/update/`.

* **Plusieurs hosts** : un host d'essai par système, en ligne de préférence. Les autres jobs portent `after_job` : ils ne
  sont remis qu'après sa réussite, et annulés sinon.
* **Agent « ancien »** : version antérieure à celle du serveur. `self_update`, dans l'inventaire, dit si l'agent sait se
  remplacer : en service, et sous Debian dans `/usr/bin`.
* Après un retour en arrière sous Debian, dpkg garde le numéro de la nouvelle version alors que l'ancien binaire est en
  place. L'essai suivant réinstalle le paquet (`--reinstall`).
* Machine coupée pendant l'échange : le bilan dépend de la version qui tourne au retour.

## 8. Politiques de mise à jour et planification

### 8.1 Héritage

```
host (si définie)  >  groupe du host (si définie)  >  globale (toujours présente)
```

Dans l'UI : *Planification* (globale + liste des politiques spécifiques), fiche **groupe**,
onglet **Politique** d'un host. « Revenir à l'héritage » supprime la politique spécifique.

### 8.2 Champs

| Champ | Valeurs | Effet |
|---|---|---|
| `mode` | `manual` / `instant` / `scheduled` | Déclenchement (voir ci-dessous) |
| `days` | 1 (lundi) … 7 (dimanche) | Jours du créneau planifié |
| `time` | `HH:MM` | Heure du créneau, dans `timezone` |
| `timezone` | IANA (`Europe/Paris`…) | Gestion correcte des changements d'heure |
| `update_scope` | `all` / `security` | Portée |
| `reboot` | `never` / `if_required` / `always` | Redémarrage après patch |
| `sources` | `apt`, `windows_update`, `winget` | Sources concernées (vide = toutes) |
| `exclusions` | motifs (virgule / ligne) | Ex. `linux-image*`, `KB5034441`, `Mozilla.Firefox` |
| `blocked` | catégories (voir 8.4) | Jamais installées ; défaut : `drivers` |
| `scan_interval` | 5 … 10080 min | « Fréquence de vérification » : 5 min, 30 min, 1 h, 1 jour ou personnalisée. Un changement est pris en compte en une à deux minutes |
| `window_minutes` | 30 … 1440 min (120) | Fenêtre de maintenance d'un créneau planifié (voir 9) |
| `autoremove` | booléen (non) | Debian : `apt-get autoremove` après un patch réussi (« Nettoyer après un patch réussi ») ; supprime aussi l'ancienne image d'un conteneur mis à jour |
| `containers` | booléen (non) | Mettre aussi à jour les conteneurs, en mode automatique ou planifié (voir 7.4) |

### 8.3 Modes

* **Manuel** : rien d'automatique. Les MAJ sont visibles ; l'opérateur clique *Patcher maintenant*,
  *Installer la sélection* (MAJ choisies une à une), ou lance une action groupée (sélection de hosts
  ou groupe entier).
* **Automatique** (`instant`) : l'agent vérifie à la fréquence choisie et ce qu'il trouve est installé
  aussitôt, selon la portée (*toutes* ou *sécurité uniquement*). À chaque passage du planificateur (30 s), si le host a au moins une MAJ
  **éligible** (portée + sources + exclusions) et aucun patch actif, un job est créé.
  Garde-fous : pas de relance pendant `retry_after_failure_minutes` si le dernier patch a échoué ; pas de
  nouveau job tant que l'inventaire post-patch n'est pas remonté.
* **Planifié** : un job est créé quand l'heure locale entre dans `[time, time + 59 min]` un jour
  sélectionné (comparaison à la seconde : jamais avant `time`, même de quelques secondes) — la fenêtre de 59 min permet de **rattraper** un créneau si le serveur redémarrait
  à l'heure pile. Chaque créneau n'est déclenché qu'une fois par host (`last_schedule_slot`).
  L'agent rafraîchit les sources avant d'appliquer : les MAJ apparues après le dernier scan sont prises.
  Les jobs planifiés/automatiques restés en file plus de 24 h (host éteint) sont annulés.

### 8.4 Bannissement de mises à jour

Deux mécanismes cumulés, appliqués **à la fois** par le serveur (affichage, compteurs, éligibilité
des modes automatique/planifié) et par l'agent (au moment d'installer, sur la liste fraîche) :

1. **Catégories bannies** (`blocked`), portées par la politique et donc héritées
   host > groupe > global (la politique la plus précise remplace entièrement les autres) :

| Catégorie | Détection |
|---|---|
| `prerelease` | `alpha`, `beta`, `rc`, `pre`, `preview`, `nightly`, `dev`, `canary`, `insider`, `snapshot`, `unstable` dans la nouvelle version ou l'Id winget, ou forme courte `134.0b3` |
| `windows_preview` | WU : titre « Preview » / « Préversion », ou MAJ facultative non sécurité (`BrowseOnly`) |
| `drivers` | WU : `Type = 2` (pilote). Bannie par défaut |
| `major` | premier composant numérique de la version qui augmente (époque Debian ignorée ; versions-dates ≥ 1990 ignorées). WU : mises à niveau de fonctionnalité |
| `kernel` | APT : `linux-image-*`, `linux-headers-*`, `linux-modules-*`, `linux-kbuild-*`, `linux-signed-*` ; Raspberry Pi : `raspberrypi-kernel*`, `raspberrypi-bootloader`, `raspi-firmware` |
| `backports` | APT : `~bpo` dans la version, ou origine `backports` / `testing` / `unstable` / `experimental` / `sid` |

   Une MAJ peut porter plusieurs catégories (ex. `140.0b3` : bêta + majeure) ; la première bannie
   donne la raison affichée.

2. **Bannissements par host** (table `host_bans`) : motif sur l'Id, le nom ou un KB (`*` final =
   préfixe), avec note, auteur et date. Bouton **Bannir** sur chaque ligne de l'onglet *Mises à jour*
   (Id winget / nom APT / premier KB), **Autoriser** pour revenir en arrière, ou saisie libre dans
   *Bannissements propres à ce host*. `*` seul est refusé (utiliser le mode manuel).

Les MAJ bannies restent visibles (badge **bannie** + raison), ne sont pas sélectionnables, et ne
comptent ni dans « MAJ en attente » ni dans le déclenchement automatique/planifié. La colonne
`updates.banned` est recalculée à chaque inventaire, modification de politique (global → tous les
hosts, groupe → ses membres, host → lui seul), changement de groupe, suppression de groupe et
ajout/retrait d'un bannissement.

### 8.5 Scripts et vérification des services

Onglet **Scripts** d'un host, ou page d'un groupe (agent ≥ 0.3.14). Réservé aux **administrateurs**, en lecture comme en
modification : un script tourne en root, ou en SYSTEM sous Windows. Les réglages d'un host remplacent en entier ceux de son
groupe. L'audit note chaque changement (`hooks.updated`, `hooks.deleted`) sans le texte des scripts.

* **Script avant** : lancé seulement s'il y a une MAJ à installer. S'il échoue, le patch est annulé.
* **Script après** : lancé même si le patch ou le script d'avant échoue, et avant un redémarrage. `HOMEOSTAT_RESULT` vaut
  `success`, `failed` ou `cancelled`. S'il échoue, le patch est en échec et la machine ne redémarre pas. Il est aussi lancé à la
  reprise d'un patch interrompu.
* Bash sous Debian, PowerShell sous Windows, 30 minutes au plus, sortie dans le journal du patch. `HOMEOSTAT_STAGE` (`before` ou
  `after`) et `HOMEOSTAT_JOB` (numéro) sont aussi définis.
* **Refuser les scripts sur une machine** : `scripts = false` dans son `agent.toml`. Un patch avec scripts y échoue, sans rien
  installer. C'est aussi le cas d'un agent trop ancien pour les lancer.
* **Vérifications** (facultatives, 20 au plus) : service démarré, port ouvert sur la machine, page web qui répond (code
  inférieur à 400, certificat non vérifié). Un job `check` part après un patch qui a installé quelque chose, ou au retour du redémarrage qui
  l'a suivi, et par le bouton *Vérifier*. Il réessaie pendant 2 minutes. Un échec ouvre une alerte critique et part dans
  « Patch en échec ».

---

## 9. Jobs : cycle de vie

```
queued ──(long-poll)──▶ sent ──(/start)──▶ running ──(/result)──▶ success | failed
   │                      │                    │
   ├─(annulation UI)──▶ cancelled             ├─(> job_timeout_minutes)──▶ failed « délai dépassé »
   └─(not_after dépassé)──▶ cancelled         ├─(« Abandonner » dans l'UI)──▶ failed « abandonné »
                          └─(> 10 min sans /start)──▶ queued   └─(agent redémarré)──▶ bilan réel repris, ou failed « interrompu »
```

* **Fenêtre de maintenance** : un job planifié porte une échéance `not_after` = création +
  `window_minutes` (politique, 120 min par défaut). Non démarré à temps (hôte éteint), il est annulé
  (« reporté au prochain créneau ») au lieu d'être lancé à son retour, par exemple en pleine journée.
* Un job `running` bloqué peut être **abandonné** (opérateur) : il passe en échec et un nouveau patch
  redevient possible. L'agent peut encore être en train de patcher : vérifier l'état (inventaire, Réparer).
* **Coupure de la machine** : l'agent écrit le job en cours et son état sur le disque (`fsync`) avant d'agir,
  puis le reprend ou le met en échec à son retour. S'il l'a perdu, il ne l'annonce plus dans `/poll` : le
  serveur met en échec tout job `running` non annoncé et démarré depuis plus d'une minute, et remet en file
  tout job `sent` non annoncé (sans attendre les 10 min, qui restent pour un agent plus ancien).
* L'erreur affichée vient du champ dédié `JobResult.error` (et non de la dernière ligne du journal).

* Un seul job **de chaque type** actif par host (doublon refusé : HTTP 409).
* Déclencheurs : `manual` (utilisateur), `instant`, `schedule`, `system` (scan initial).
* Chaque job stocke le **journal complet** (sortie apt / WUA / winget, tronqué à 2 Mo en gardant la
  fin), la liste des MAJ appliquées, le nombre d'échecs, l'erreur résumée.
* Un patch est en **échec** si une seule MAJ éligible n'a pas pu être appliquée ; le host passe
  alors à l'état **« En erreur »** (dashboard) jusqu'au prochain patch réussi.

États d'un host : `pending` (pas encore enrôlé) · `online` · `offline` (pas de contact depuis
`offline_after_secs`, 180 s par défaut ; le long-poll garantit un contact toutes les ~50 s) ·
`error` (dernier patch en échec, ou liste des MAJ non rafraîchie).

**Surveillance** (planificateur, toutes les 30 s) et webhooks (`notify.on_host_events`) :

| Événement | Quand | Retour |
|---|---|---|
| `host.offline` | plus de contact depuis `offline_after_secs` (une seule fois par absence ; pas pendant les `offline_after_secs` qui suivent le démarrage du serveur) | `host.online` au contact suivant |
| `host.disk_low` | à la réception d'un inventaire, un volume sous son seuil : `/boot*` < `boot_min_free_mb`, autre point Debian < `disk_min_free_mb`, volume Windows < `windows_min_free_mb` (une seule fois tant que ça dure) | alerte levée quand l'espace redevient suffisant |

**Vérification après redémarrage** (tout redémarrage lancé par Homeostat : après un patch ou à la
demande ; agent ≥ 0.1.3) :

| Événement | Quand |
|---|---|
| `host.reboot_timeout` | machine pas revenue `reboot_timeout_minutes` (15) après la demande. Si elle répond sans avoir redémarré, un scan de contrôle est demandé et l'alerte part 10 min plus tard |
| `host.reboot_failed_units` | machine revenue, mais avec des services en échec qui ne l'étaient pas avant |
| `host.rebooted` | machine revenue après une alerte `host.reboot_timeout` (un retour normal n'envoie rien) |

* L'inventaire porte l'heure de démarrage (`boot_time`) et les services en échec (`failed_units`) :
  `systemctl list-units --state=failed` sous Debian ; sous Windows, services automatiques arrêtés
  avec un code d'erreur (hors 1077, « jamais démarré »).
* **Jamais signalé** : `MapsBroker` (cartes hors connexion), qui s'arrête sur une erreur dès qu'il n'a rien à faire. Un
  autre service s'ignore host par host depuis la fiche (*Ignorer sur ce host*) : plus d'alerte ni de message après un
  redémarrage. La liste est dans l'onglet *Système*, pour le signaler de nouveau.
* Le redémarrage est prouvé par le **changement** de l'heure de démarrage, donc sans dépendre de
  l'écart d'horloge entre l'agent et le serveur.
* L'agent attend la fin du démarrage avant de relever les services (Debian :
  `systemctl is-system-running --wait`, 2 min max ; Windows : 4 min après le démarrage).
* Le bilan est ajouté au journal du job, à l'audit et à la fiche du host (« Dernier redémarrage »).
  Les services en échec restent affichés tant qu'ils le sont. Un host pas revenu est `error`
  (ou `offline`).

L'alerte disque est aussi affichée sur la fiche du host (« Disque presque plein »), dans la liste
des hosts (pastille *disque*) et le dashboard, **avant** qu'un patch n'échoue faute de place.
Chaque événement est journalisé dans l'audit.

### Alertes de la console

La page **Alertes** est indépendante des notifications. Les alertes sont déduites
de l'état des hosts, au plus une ouverte par host et par type :

| Type | Gravité |
|---|---|
| Dernier patch en échec, vérification des services en échec, machine pas revenue d'un redémarrage, conteneur à recréer, disque qui annonce sa panne | critique |
| Hors ligne, liste des MAJ non rafraîchie, disque presque plein ou à surveiller, fin de support du système, services en échec, Docker introuvable ou arrêté, conteneurs non mis à jour | attention |

Une alerte se ferme d'elle-même quand le problème disparaît. Un opérateur peut la **marquer résolue** :
elle ne se rouvre pas tant que c'est le même incident, mais un nouvel échec en ouvre une autre.

### Notifications

**Paramètres → Notifications** : autant de notifications que voulu, chacune avec ses événements et un bouton
d'essai.

| Moyen | Réglages |
|---|---|
| E-mail | serveur SMTP, port, chiffrement (STARTTLS 587, TLS 465, aucun), utilisateur et mot de passe facultatifs, expéditeur, destinataires |
| Discord | URL du webhook du salon |
| Telegram | jeton du bot, identifiant de la conversation |
| ntfy | serveur, sujet, jeton facultatif |
| Gotify | serveur, jeton d'application |
| Webhook | URL ; reçoit le JSON décrit ci-dessous |

Événements au choix : patch en échec, patch réussi, host hors ligne et retour, disque presque plein ou en mauvais état,
fin de support du système, redémarrage, Docker introuvable, sauvegarde du serveur en échec, nouvelle version sur GitHub, résumé hebdomadaire.

* Les événements sont réunis pendant 5 s ; au-delà de 3, un seul message les résume (`"event":"digest"`
  pour un webhook).
* Un envoi raté est retenté après 15 s puis 2 min, sauf refus définitif. Le dernier envoi et la dernière
  erreur s'affichent sur la notification.
* Mots de passe, jetons et URL de webhook sont dans la base (à protéger avec ses sauvegardes) et ne sont
  jamais rendus par l'API. Changer le serveur d'une notification oblige à ressaisir son secret.
* STARTTLS est exigé quand il est choisi : pas d'envoi en clair si le serveur ne le propose pas.

**Résumé hebdomadaire** : un message par semaine aux notifications qui ont cet événement (désactivé par défaut), lundi à
8 h sauf réglage contraire (*Jour et heure*, ou *Envoyer maintenant*). Il donne les patchs réussis et en échec des
7 derniers jours, puis les machines hors ligne, en échec, au disque presque plein ou en mauvais état, aux services qui ne répondent pas, en fin de support, avec une faille exploitée à corriger, avec des MAJ en attente ou à
redémarrer. Il porte sur tout le parc.

### Santé des disques

Relevé au plus toutes les 6 heures (agent ≥ 0.3.14), dans l'onglet **Système**. Rien n'est relevé dans un conteneur ni sur un disque
virtuel.

* **Debian** : `smartctl`, du paquet `smartmontools`, présent dans les dépôts de Debian. S'il manque sur une machine qui a un disque lisible (ni carte SD, ni clé USB), un bouton
  l'installe : panneau *Santé des disques*, ou action groupée de la page **Hosts** (job `disk_tools`). Homeostat ne l'installe
  jamais de lui-même. Un disque en veille n'est pas réveillé. Le paquet lance aussi `smartd` : s'il s'arrête en erreur faute de disque à
  surveiller, son service est désactivé, et la tâche le dit. L'usure n'est pas montrée si `smartctl` ne connaît pas le modèle du disque.
* **Windows** : `Get-PhysicalDisk` et ses compteurs de fiabilité, sans rien installer.

| Verdict | Quand |
|---|---|
| En panne | le disque annonce sa propre panne, ou une alerte critique (NVMe) |
| À surveiller | secteurs réalloués, en attente ou illisibles, erreurs de support, usure de 90 % ou plus, avertissement de Windows |

Une notification part quand un disque passe à l'un de ces états (`host.disk_failing`, événement « Disque »).

### Fin de support

Homeostat connaît la fin des correctifs de sécurité gratuits de Debian 10 à 13, Windows 10 et 11, et Windows Server 2008 R2 à 2025. Elle s'affiche dans
l'onglet **Système**. Une alerte s'ouvre 90 jours avant, et une notification part à ce moment, puis à la date
(`host.support`). Debian : la date est celle de l'équipe LTS. Windows : les correctifs payants (ESU) sont indiqués à part. Les dates sont dans
`crates/server/src/support.rs` et suivent les versions d'Homeostat.

### Mode maintenance

Bouton *Maintenance* de la fiche host (droit *Alertes*), jusqu'à 30 jours par l'API. Jusqu'à la fin :

* aucune alerte ne s'ouvre et aucune notification de problème ne part pour ce host ; les alertes déjà ouvertes se ferment normalement ;
* il ne compte plus dans « Problèmes » du widget Homepage, et les déclencheurs Zabbix de ce host se taisent ;
* les patchs automatiques et planifiés **continuent**.

À la fin, ce qui dure encore apparaît dans *Alertes*. Un message part aussi pour une machine toujours hors ligne, un disque
presque plein ou un redémarrage non terminé, mais pas pour un patch raté pendant la maintenance. Mise en place et fin sont dans l'audit (`host.maintenance`).

### Webhook

Le webhook de `server.toml` (`[notify]`) reste disponible, à côté de ces notifications. Charge utile JSON (champ `text` pour Slack/Mattermost/Teams, `content` pour Discord) :

```json
{"event":"host.offline","text":"🔌 Homeostat — srv-01 hors ligne (dernier contact …)",
 "content":"…","host":"srv-01","last_seen":"2026-12-21T23:02:52Z"}
```

Une notification *Webhook* reçoit en plus `backup.failed` (`error`) et `backup.local` (`detail` : sauvegarde faite sur le disque
du serveur, à la reprise d'un dossier réglé en 0.3.4).

`host.disk_low` ajoute `"alerts":["/boot : 120 Mio libres sur 470 Mio (minimum 200 Mio)"]`.

`release.available` (intégration GitHub) porte `project`, `version` et `url`. `report.weekly` porte le résumé dans `text`.

### Intégrations

Page **Intégrations** : services extérieurs reliés au serveur. Les appels partent du **serveur**, jamais des
agents. Tout est désactivé par défaut, et un service désactivé n'est pas contacté. Chaque carte donne le dernier
contact réussi et la dernière erreur. Seul un administrateur règle une intégration ; chaque changement est audité.
Les jetons sont chiffrés avec `pki/secrets.key` et ne ressortent ni dans l'API, ni dans les journaux, ni dans
l'audit. Une intégration en panne n'arrête ni les agents, ni les patchs, ni l'interface.

### Failles (CVE)

Chaque MAJ en attente porte les failles qu'elle corrige, avec leur note CVSS et la mention « Exploitée » si la CISA a constaté
des attaques. Le serveur télécharge une fois par jour des **listes publiques entières** et fait le rapprochement lui-même : ni les
noms des machines ni leurs paquets ne sortent.

* **Facultatif** : rien n'est téléchargé tant qu'un administrateur ne l'a pas activé dans **Intégrations**. Volume : 100 Mo par jour
  avec des machines Debian ; avec des machines Windows, 200 Mo la première fois, puis 50 Mo par jour. Mémoire : environ 100 Mo de
  plus pendant le téléchargement, 20 Mo ensuite. Disque : 100 Mo le temps de lire les listes.
* **Debian** : liste OSV de toutes les versions de Debian, reprise du suivi de sécurité de Debian ; seules celles du parc sont gardées. Une faille
  est montrée si la version corrigée est entre celle installée et celle proposée. Celles que Debian juge sans importance sont
  écartées. Seuls les agents ≥ 0.3.14 envoient le paquet source nécessaire.
* **Windows** : bulletins du MSRC des 4 derniers mois, par numéro de KB. Celui du mois est repris chaque jour, les autres chaque semaine. Rien pour winget.
* **Accès sortant du serveur** : `osv-vulnerabilities.storage.googleapis.com`, `raw.githubusercontent.com`, `api.msrc.microsoft.com`, en HTTPS.
* Une liste inchangée n'est pas reprise. Source injoignable : nouvel essai 2 heures plus tard. Réponse illisible : le lendemain. Les listes précédentes restent en service.
* Une liste que sa source ne tient plus à jour (Debian : plus de 14 jours ; CISA : plus de 60) est refusée, avec sa date dans *Dernière erreur*.
* **Conservation** : 7 jours au plus, réglable de 1 à 90 (`keep_days`). Chaque téléchargement remplace la liste précédente. Une liste
  qui n'a pas été renouvelée dans ce délai est effacée, avec les failles qu'elle montrait : serveur sans accès sortant, version de
  Debian qui n'est plus dans le parc, vieux bulletin Windows.
* *Désactiver* efface les listes et arrête les téléchargements.

### GitHub

Signale qu'un projet a publié une version que le dépôt du paquet ne propose pas encore. **Rien n'est installé** : un
paquet pris sur GitHub ne passe pas par la signature du dépôt. Le host garde son état « à jour » et son compteur.

* **Projets suivis** : un projet (`propriétaire/projet`) et les paquets installés à comparer. Homeostat propose les
  paquets venus d'un autre dépôt que Debian, Ubuntu, Proxmox ou Raspberry Pi et dont la page est sur GitHub (agent ≥ 0.3.8) ; un projet
  s'ajoute aussi à la main, avec n'importe quel agent.
* **Vérification** : une fois par jour et par projet, à une heure qui varie, ou « Vérifier maintenant ».
  `releases/latest`, ou la version la plus haute parmi les 20 dernières si les préversions sont incluses.
* **Limites** : 60 demandes par heure et par adresse IP sans jeton, 5 000 avec. Limite atteinte : plus aucune demande avant
  l'heure donnée par GitHub, même à la main. GitHub injoignable : nouvel essai après une heure environ, le dernier
  résultat reste affiché avec sa date.
* **Comparaison** : sur les nombres seuls, sans nom de projet, « v », époque ni révision Debian. `v1.2.3-BETA` vaut
  donc `1.2.3`. Une étiquette sans numéro (`nightly`, une date) est affichée sans conclusion. Rien n'est annoncé si apt
  propose déjà cette version ou une plus récente.
* **Ignorer cette version** la masque sur tous les hosts jusqu'à la suivante.
* **Homeostat lui-même** : sa version s'affiche sous le logo, suivie de « à jour », de « … disponible » ou de « non
  vérifiée ». Un clic ouvre le détail : résultat, raison d'un échec, « Vérifier maintenant », nouveautés de toutes les
  versions sorties depuis celle installée et, pour un administrateur, la commande de mise à jour (paquet Debian ou
  Docker, selon l'installation reconnue ; Homeostat ne la lance pas lui-même). Le serveur demande les
  dernières Releases de `Dii4s/Homeostat` à chaque connexion (un essai de moins de 5 minutes est réutilisé) et une fois
  par jour, que l'intégration GitHub soit activée ou non ; un administrateur peut arrêter ces demandes au même
  endroit. Aucun jeton n'est utilisé, même si l'intégration en a un. Les préversions sont ignorées. Sans réponse depuis trois jours, « à jour » ne se dit plus. Rien ne se met à jour tout seul.
* **Notifications** : `release.available`, une seule fois par version, pour les projets suivis comme pour Homeostat.

### Portainer

Le fichier Compose d'une stack créée dans Portainer reste dans le volume de Portainer : l'agent voit ses conteneurs
mais ne peut pas les mettre à jour. Le serveur passe donc par l'API de Portainer (essayé avec la CE 2.45.6). Un Portainer
correspond à un host ; l'agent n'est pas nécessaire pour ses stacks.

**Relier un Portainer** : nom, host, adresse, clé API (*Mon compte → Jetons d'accès*).

* La clé d'un administrateur donne tous les droits sur ce Portainer, donc sur la machine. Un compte ordinaire ne voit que
  ses stacks, et Portainer peut lui interdire de redéployer celles qui montent des dossiers de l'hôte.
* Certificat non reconnu : la connexion s'arrête **avant l'envoi de la clé** et l'empreinte est montrée. Une fois
  acceptée, seul ce certificat est admis ; s'il change, plus rien n'est envoyé jusqu'à une nouvelle confirmation.
* Changer l'adresse oblige à ressaisir la clé. `http://` est accepté, avec un avertissement : la clé circule en clair.

**Relevé** : stacks et conteneurs toutes les 5 minutes, registres au plus une fois par heure (« Vérifier maintenant » les
interroge tout de suite), par l'intermédiaire de Portainer et avec ses accès aux registres.

**Jamais redéployés** : une stack arrêtée ou sans conteneur en marche, une stack écrite dans l'éditeur de Portainer et non
déployée depuis Git, la stack d'Homeostat, et Portainer lui-même (sa nouvelle version est signalée). Une image
construite sur place n'est comparée à aucun registre. Une stack dont un conteneur **banni** a une nouvelle version attend :
Portainer télécharge toutes les images d'une stack à la fois.

**Mise à jour** (« Pull and redeploy »), stack par stack dans l'ordre choisi (1 à 99, 99 en dernier ; à réserver au
reverse proxy) :

1. La stack est relue. Les images en service reçoivent une étiquette `homeostat-precedent/…` : sans elle, Docker 29
   les supprime dès le téléchargement. Si l'une n'est plus sur la machine, rien n'est lancé.
2. Portainer relit le **dépôt Git** et recrée **tous** les conteneurs de la stack, même à jour. Une modification du fichier
   Compose pas encore déployée part donc avec. Les variables de la stack sont renvoyées telles quelles.
3. Portainer répond avant la fin : Homeostat attend, puis regarde les conteneurs. Mêmes critères que l'agent (7.4) : 15 s sans
   redémarrage, contrôle de santé.
4. Échec : les anciennes images sont remises et la stack redéployée sans téléchargement. La version est **Refusée** : plus
   jamais installée seule, relançable à la main. Un déploiement coupé ne fait pas refuser la version. **Les données d'une
   base déjà convertie ne reviennent pas en arrière.**
5. Réussite : l'ancienne image est supprimée, sauf si un autre conteneur l'utilise, même arrêté.

Un conteneur qui passe par le réseau d'un autre (`network_mode: "container:vpn"`) est redéployé après lui, une fois
son tunnel (`tun…` ou `wg…`) remonté.

**Manuel par défaut**, même si la politique du host est automatique. *Automatique* s'active stack par stack et suit alors le
mode de la politique du host, si elle met les conteneurs à jour.

**Coupures.** Serveur Homeostat arrêté pendant un redéploiement : au retour, l'état réel est relu, la stack en cours est
menée à son terme sans être redemandée, les suivantes sont annoncées comme non faites. Un redéploiement en cours ne
s'abandonne pas. Jobs de l'agent et redéploiements ne se chevauchent pas sur un même host.

**Secrets** : la clé est chiffrée en base. Les variables des stacks ne sont ni enregistrées, ni affichées ; leurs valeurs (4
caractères ou plus) sont masquées dans les journaux de conteneurs repris en cas d'échec.

### Supervision Zabbix

**Intégrations → Zabbix** : télécharger le modèle de sa version (7.0 LTS ou 8.0), créer le jeton (affiché
une seule fois). Chaque fichier contient deux modèles ; lier **un seul** des deux au host qui porte le serveur :

| Modèle | En plus de l'état du parc | Demande |
|---|---|---|
| **Homeostat natif** | service systemd, mémoire, processeur, place du volume de données | agent Zabbix 2 |
| **Homeostat conteneur** | état, santé, redémarrages, mémoire, processeur du conteneur | agent Zabbix 2 avec accès à la socket Docker (`usermod -aG docker zabbix`) |

Macros à remplir : `{$HOMEOSTAT.URL}` (`https://serveur:7272`, joignable depuis le serveur ou le proxy Zabbix) et
`{$HOMEOSTAT.TOKEN}` ; `{$HOMEOSTAT.CONTAINER}` si le conteneur ne s'appelle pas `homeostat`. L'état du parc
vient de `GET /api/monitoring` (`Authorization: Bearer <jeton>`, lecture seule, compteurs et état des hosts) ;
chaque host Homeostat est découvert et suivi (en ligne, MAJ, sécurité, conteneurs, redémarrage, disque,
dernier patch, Docker). Avec la sauvegarde automatique, la réponse contient `backup` (`enabled`, `failed`, `last_ok`). Après un démarrage du serveur, chaque host garde son état d'avant l'arrêt pendant
`offline_after_secs`, le temps que les agents rappellent. Remplacer ou révoquer le jeton coupe l'accès tout de suite.

Tant que `{$HOMEOSTAT.URL}` garde sa valeur d'origine (`https://homeostat.invalid:7272`, un domaine réservé qui ne mène
nulle part), une alerte « Adresse Homeostat non réglée » le dit. Le modèle ne vérifie pas le certificat, celui d'origine
étant auto-signé. S'il est public : dans le modèle, élément « État du parc (brut) », cocher **SSL verify peer** et
**SSL verify host** ; à refaire après chaque import du modèle.

Les modèles existent en français, anglais et espagnol. Identifiants, clés, macros et noms techniques sont les mêmes :
importer une autre langue par-dessus change les textes et garde l'historique.

Modifier un modèle : éditer `packaging/zabbix/generate.py` (textes français) et `lang.json` (traductions), puis lancer
`generate.py` (`python3-yaml`) ; il écrit les six fichiers, embarqués dans le serveur. Un texte sans traduction
l'arrête, et la CI vérifie que les fichiers correspondent.

En maintenance, un host a `maintenance` à `true` dans la réponse, et ses quatre déclencheurs (hors ligne, disque, dernier
patch, Docker) se taisent. Le modèle marche aussi avec un serveur plus ancien : l'élément vaut alors 0.

### Widget Homepage

**Intégrations → Homepage → Créer le bloc à coller** : le bloc va dans le `services.yaml` de Homepage. Il utilise son widget
`customapi`, sans rien installer. Le jeton n'est affiché qu'une fois, ne sert qu'à cette lecture et est indépendant de
celui de Zabbix. L'adresse doit être joignable depuis le serveur de Homepage : elle se change dans la fenêtre, avant de copier le bloc.

| Case | Nombre de machines |
|---|---|
| Sécurité | avec au moins une MAJ de sécurité |
| Mises à jour | avec au moins une MAJ, sécurité ou non, ou un conteneur à mettre à jour |
| À redémarrer | avec un redémarrage à faire |
| Problèmes | hors ligne, dernier patch en échec ou disque presque plein ; pas pendant une maintenance |

Homepage montre quatre cases au plus par widget. Sous les cases, la liste des machines à traiter (les problèmes d'abord),
avec un lien vers leur fiche.

---

## 10. Interface web et API REST (7272)

### 10.1 Écrans (barre latérale)

| Menu | Contenu |
|---|---|
| **Dashboard** | Hosts en ligne, MAJ en attente (dont sécurité), redémarrages requis, patchs réussis sur 30 jours ; répartition des hosts par état et par système ; courbe des MAJ en attente sur 30 jours (un relevé par jour, à partir de l'installation de la 0.2.0) ; derniers patchs ; alertes ouvertes. Chaque chiffre mène à la liste filtrée. |
| **Hosts** | Liste filtrable (nom/IP, état, besoin : MAJ, sécurité ou redémarrage, OS, groupe), sélection multiple et actions groupées, dont **Changer de groupe**. **Exporter** : les hosts affichés, en CSV. **Ajouter un host** : architectures disponibles, commande d'installation, puis suivi en direct (agent connecté, inventaire reçu, prêt). Fiche host : état, problèmes à traiter, onglets **Mises à jour** (installation ciblée, failles corrigées, dépôts et leur état, **Bannir** / **Autoriser**, disques, réglage automatique), **Conteneurs** (si Docker est géré), **Système** (noyau, processeur, mémoire, démarrage, fin de support, santé des disques, groupe, notes), **Réseau**, **Applications**, **Patchs**, **Politique**, **Scripts** (administrateurs). Actions : Renommer (crayon à côté du nom ; le nom d'hôte de la machine ne change pas), Scanner, Vérifier, Redémarrer, Réparer, Réenrôler, Supprimer, Patcher. |
| **Groupes** | CRUD, couleur (palette de 40, réglage fin ou code `#RRGGBB`, ou aucune ; celles des autres groupes sont marquées), membres (*Ajouter des hosts*), politique de groupe, *Scanner tout* / *Mettre à jour les conteneurs* / *Patcher tout*. Déplacer des hosts vers un groupe qui a sa propre politique affiche un avertissement |
| **Planification** | Politique globale + tableau des politiques spécifiques avec prochaine exécution |
| **Logiciels** | Inventaire transverse : un logiciel/paquet → versions présentes → hosts concernés |
| **Tâches** | Historique filtrable des patchs, conteneurs, scans, redémarrages et réparations ; en cours d'abord. Une action sur plusieurs hosts est un lot : une ligne avec ses comptes, à déplier. Détail : étapes, avancement et **journal en direct**, MAJ appliquées, annulation ou abandon. *Actualiser* garde filtres, lots dépliés et position |
| **Alertes** | Ouvertes et résolues, avec gravité, durée et auteur de la résolution |
| **Journaux** | Audit (filtrable) ; journal technique du serveur (admin) |
| **Utilisateurs** | Comptes : rôle, groupes, activation, réinitialisation, retrait de la double authentification ; comptes LDAP/OIDC provisionnés automatiquement. Groupes d'utilisateurs et leurs droits (5.5) |
| **Intégrations** | GitHub (jeton, projets suivis et proposés, vérification), Portainer (adresse, clé, certificat), Zabbix (modèles, jeton), Homepage (bloc à coller), failles (CVE) ; état de chaque service |
| **Paramètres** | Sauvegarde et restauration (admin), notifications, canal agents (adresses, empreinte), double authentification imposée, état des fournisseurs d'authentification, agents téléchargeables |
| **Mon compte** (nom en bas du menu) | Double authentification, codes de secours, mot de passe |

Le menu et les boutons suivent les droits du compte (5.5) ; l'API les vérifie de son côté.

**Langue** (section Système du menu, droit de modification sur Paramètres) : français, anglais ou espagnol, pour toute
l'application et tous les comptes, sans redémarrage. Les pages ouvertes ailleurs suivent en une quinzaine de secondes.

Barre du haut : **recherche globale** (`Ctrl K`) dans les hosts, les paquets et les tâches, et bascule
clair / sombre (choix gardé dans le navigateur, thème du système par défaut).

Les polices (Inter, JetBrains Mono) et les icônes (Lucide) sont embarquées : l'interface ne contacte
aucun site tiers. Licences : `crates/server/ui/LICENCES-TIERCES.txt`.

### 10.1 bis Langues

* Le texte français du code sert de clé. Les traductions sont dans `crates/server/lang/en.json` et `es.json` :
  `ui` (interface), `server` (messages du serveur et des agents), `scripts` (installation). Sans traduction, le
  français s'affiche.
* **Interface** : tout texte passe par `` T`…` `` ou `T('…')` (`ui/i18n.js`). Dans la clé, `{0}` est une valeur et
  `<1>…</1>` une balise de la phrase. Nombres accordés : `plural(n, 'tâche')`, ou `many(n) ? … : …`.
* **Serveur** : les messages restent en français dans le code et en base. Ils sont traduits en sortant (`src/i18n.rs`) :
  réponses de l'API, notifications, webhook. Ce qui est déjà enregistré suit donc aussi un changement de langue.
* **Restent en français** : le journal d'une tâche, écrit par l'agent, les commandes `homeostat-server` et
  `homeostat-agent`, et le journal technique. Liste : `packaging/i18n/untranslated.txt`.
* **CI** : `packaging/i18n/check.py` échoue si un texte n'a pas sa traduction, ou si une traduction ne sert plus.
* **Documentation** : l'anglais d'abord (`CHANGELOG.md`, `docs/TECHNICAL.md`), le français à côté (`CHANGELOG.fr.md`,
  `docs/TECHNIQUE.md`). `packaging/i18n/docs.py` échoue en CI si l'un a une section, une ligne de tableau ou une puce que
  l'autre n'a pas.
* **Ajouter une langue** : un fichier dans `crates/server/lang/`, une ligne dans `LANGUAGES` et `CATALOGS` (`src/i18n.rs`).

### 10.2 API REST

Préfixe `/api`, JSON, cookie de session ; header `X-CSRF-Token` pour POST/PUT/PATCH/DELETE.

Droits : rubrique et niveau (5.5), « L » lecture, « M » modification, sur le host ou le groupe visé.

| Méthode | Chemin | Droit |
|---|---|---|
| GET | `/auth/providers` | — |
| POST | `/auth/login` `{username,password}` → le compte, ou `{mfa:true, ticket}` | — |
| POST | `/auth/mfa` `{ticket, code}` (code de l'application ou de secours) | — |
| POST | `/auth/logout` · GET `/auth/me` (droits compris) | connecté |
| POST | `/me/password` `{current,new}` | connecté (local) |
| GET | `/me/mfa` · POST `/me/mfa/setup` `{password}` · `/enable` `{code}` · `/disable` `{password,code}` · `/codes` `{code}` | connecté (local, LDAP) |
| GET | `/dashboard` · `/summary` (compteurs du menu, version et dernière Release) · `/search?q=` | connecté, filtré selon ses droits |
| GET | `/alerts?resolved&limit` · POST `/alerts/{id}/resolve` | alertes L · M |
| GET/POST | `/hosts` (`?search&os&group&state`) / `{name, os, group_id, notes}` | hosts L · M |
| POST | `/hosts/bulk` `{host_ids[] \| group_id, action, scope?, reboot?}` → `{created[], skipped[], batch}` (hosts hors droits ignorés) | tâches ou conteneurs M |
| POST | `/hosts/group` `{host_ids[], group_id \| null}` → `{moved, skipped}`, une ligne d'audit par host | hosts M (host et groupe d'arrivée) |
| GET/PATCH/DELETE | `/hosts/{id}` | hosts L · M |
| POST | `/hosts/{id}/units` `{unit, ignored}` (service à ne plus signaler) | alertes M |
| POST | `/hosts/{id}/maintenance` `{until}` (date de fin, ou `null` pour finir) | alertes M |
| POST | `/hosts/{id}/token` (nouveau jeton + commandes) | hosts M |
| GET | `/hosts/{id}/repos` (dépôts apt et leur état) | tâches L |
| GET/PUT/DELETE | `/hooks/{group\|host}/{id}` `{before, after, checks[]}` | admin |
| GET | `/hosts/{id}/packages?search&source` · `/hosts/{id}/updates` · `/hosts/{id}/containers` | hosts · tâches · conteneurs L |
| POST | `/hosts/{id}/actions` `{action: scan\|upgrade\|containers\|reboot\|repair\|agent\|check\|disk_tools, scope?, reboot?, only?[], apply?, from_job?}` | tâches ou conteneurs M |
| GET/POST/DELETE | `/hosts/{id}/bans` / `{pattern, note?}` / `/hosts/{id}/bans/{ban_id}` | planification M (lecture : tâches, conteneurs ou planification L) |
| GET/POST | `/groups` `{name, description, color?}` · PUT/DELETE `/groups/{id}` (`color` : `gray`, `blue`, `green`, `orange`, `red`, `violet` ou vide ; absente : inchangée) | hosts L · M (création et suppression : tout le parc) |
| GET | `/policies` · GET/PUT/DELETE `/policies/{global\|group\|host}/{id}` | planification L · M |
| GET | `/jobs?host&status&kind&limit` · `/jobs/{id}` · `/jobs/{id}/live?rev&from` | tâches ou conteneurs L |
| POST | `/jobs/{id}/cancel` (en attente : annulé ; en cours : abandonné → échec, sauf redéploiement par Portainer) | tâches ou conteneurs M |
| GET | `/software?q=` · `/software?name=&source=` | hosts L |
| GET | `/audit?q&limit` | audit L |
| GET | `/logs?limit` | admin |
| GET | `/settings` (sans le droit : version, fuseaux et architectures des agents seulement) | paramètres L |
| PUT | `/settings/addresses` `{fallbacks: null \| [..]}` | paramètres M |
| PUT | `/settings/mfa` `{required: none\|write\|all}` | admin |
| GET/POST | `/contacts` · PUT/DELETE `/contacts/{id}` · POST `/contacts/test` | paramètres L · M |
| GET/PUT | `/contacts/weekly` `{day, time, timezone}` · POST `/contacts/weekly/run` | paramètres L · M |
| GET | `/monitoring` (état du parc) | jeton Zabbix |
| GET | `/homepage` (compteurs et machines à traiter) | jeton Homepage |
| POST/DELETE | `/homepage/token` | admin |
| POST/DELETE | `/monitoring/token` | admin |
| GET | `/monitoring/templates/zabbix-{7.0\|8.0}[-en\|-es].yaml` | connecté |
| GET | `/integrations` (projets GitHub : admin seulement) | paramètres L |
| PUT | `/settings/language` `{language: fr\|en\|es}` | paramètres M |
| GET/PUT/POST | `/version` · `/version` `{automatic}` (admin) · `/version/check` | connecté |
| PUT | `/integrations/github` `{enabled?, token?}` · POST `/integrations/github/test` · POST `/integrations/github/check` | admin |
| POST | `/integrations/github/projects` `{repo, packages, prereleases}` · PUT/DELETE `…/projects/{id}` · POST `…/projects/{id}/ignore` `{tag}` | admin |
| PUT | `/integrations/cve` `{enabled, keep_days?}` · POST `/integrations/cve/check` | admin |
| POST | `/integrations/portainer/test` `{url, key, fingerprint?, id?}` → version, environnements, ou empreinte à accepter | admin |
| POST | `/integrations/portainer` `{name, url, key, fingerprint?, host_id, env_id}` · PUT/DELETE `…/{id}` · POST `…/{id}/enable` `{enabled}` | admin |
| GET | `/hosts/{id}/portainer` (stacks et conteneurs) | conteneurs L |
| POST | `/portainer/{id}/check` · `/portainer/{id}/update` `{stacks[]}` | conteneurs M |
| PATCH | `/portainer/{id}/stacks/{stack}` `{auto?, rank?}` | planification M |
| GET | `/releases?host=` (versions publiées et pas encore dans le dépôt) | hosts L |
| GET/POST | `/users` · PATCH/DELETE `/users/{id}` · DELETE `/users/{id}/mfa` | comptes L · M |
| GET | `/user-groups` · POST/PUT/DELETE `/user-groups/{id}` | comptes L · admin |
| GET | `/backups` · PUT `/backups/config` · POST `/backups/run` · GET/DELETE `/backups/files/{nom}` | admin |
| POST | `/backups/import` (fichier) → `/backups/open` `{name?, password}` → `/backups/restore` `{id}` · DELETE `/backups/restore` | admin |

Hors `/api` : `/auth/oidc/login`, `/auth/oidc/callback`, `/healthz`, et `/install.sh`, `/install.ps1`, `/downloads/*`, `/api/v1/downloads` quand ils servent (§ 5.2).

---

## 11. Authentification : local, LDAP/AD, OIDC

Les trois méthodes peuvent être actives simultanément.

### 11.0 OIDC : protections du flux

* `state` (192 bits) **lié au navigateur** par un cookie `homeostat_oidc` (`HttpOnly`, chemin
  `/auth/oidc`, 10 min) : un lien de callback forgé par un tiers est refusé (« login CSRF »).
* `state` à usage unique et valable **10 min**, `nonce` vérifié, PKCE S256, `iss`/`aud`/`exp` contrôlés.

### 11.1 Comptes locaux

* Au **premier démarrage**, le compte `admin` est créé avec `auth.local.initial_admin_password`
  ou un mot de passe aléatoire écrit **uniquement** dans `<data_dir>/initial-admin-password` (0600) :
  jamais dans le journal systemd ni dans `/var/log/homeostat/`, ni dans la sortie du paquet .deb.
* **Changement obligatoire** (`users.must_change_password`) pour : le compte initial, un compte créé
  ou un mot de passe fixé par un admin, `reset-password`. Tant qu'il n'est pas fait, l'API ne répond
  qu'à `/auth/me`, `/auth/logout` et `/me/password` (403 sinon) ; l'UI impose le formulaire.
  Le fichier `initial-admin-password` est supprimé au changement.
* Réinitialisation : `homeostat-server reset-password [utilisateur] [--password …]`.

### 11.1 bis Double authentification (TOTP)

Comptes locaux et LDAP ; un compte OIDC la règle chez son fournisseur d'identité. Chacun l'active dans
**Mon compte** : mot de passe, QR code (toute application TOTP, RFC 6238 : SHA-1, 6 chiffres, 30 s), premier code,
puis **10 codes de secours** affichés une seule fois.

* Secret de 160 bits, chiffré en base (ChaCha20-Poly1305, clé hors de la base) ; codes de secours de 80 bits, à
  usage unique, seule leur empreinte est gardée.
* Un code accepté ne l'est **jamais une seconde fois**. Décalage d'horloge toléré : 30 s.
* Après le mot de passe, la seconde étape a **5 minutes et 5 essais** ; ses échecs comptent aussi dans
  l'anti-bruteforce du compte.
* La désactiver demande le mot de passe **et** un code.
* **Obligation** (Paramètres, admin) : facultative, comptes qui peuvent modifier, ou tous. Un compte concerné ne
  peut rien faire d'autre que l'activer.
* Téléphone perdu : code de secours ; sinon *Utilisateurs → Modifier → Retirer la double authentification* ;
  sinon, sur le serveur, `homeostat-server reset-mfa <utilisateur>`.

### 11.2 LDAP / Active Directory

Ordre à la connexion : si l'identifiant correspond à un compte **local**, seul le mot de passe local
est testé ; sinon, LDAP :

1. bind avec le compte de service (`bind_dn` / `bind_password`) ;
2. recherche `user_filter` (`{username}` échappé RFC 4515) sous `user_base_dn` — exactement 1 résultat ;
3. **bind avec le DN trouvé et le mot de passe saisi** (mot de passe vide refusé : évite le bind anonyme) ;
4. rôle = premier groupe trouvé parmi `admin_groups` > `operator_groups` > `viewer_groups`
   (comparaison sur le DN complet **ou** le CN), sinon `default_role` (`none` = refus).

Le compte est créé/mis à jour en base (`source = ldap`) ; le rôle est **recalculé à chaque
connexion**, les groupes d'utilisateurs Homeostat sont gardés. LDAPS (`ldaps://`) ou StartTLS (`starttls = true`) recommandés.

```toml
[auth.ldap]
enabled = true
url = "ldaps://dc01.corp.lan:636"
bind_dn = "CN=svc-homeostat,OU=Services,DC=corp,DC=lan"
bind_password = "…"
user_base_dn = "OU=Utilisateurs,DC=corp,DC=lan"
user_filter = "(&(objectClass=user)(sAMAccountName={username}))"
admin_groups = ["GG-Homeostat-Admins"]
operator_groups = ["GG-Homeostat-Operateurs"]
default_role = "none"
```

### 11.3 OIDC

Flux *authorization code* + **PKCE S256** + `state` + `nonce`.

1. `/auth/oidc/login` → découverte `.well-known/openid-configuration`, redirection vers l'IdP ;
2. `/auth/oidc/callback` → échange du code au *token endpoint* (secret client), contrôle
   `iss`, `aud`, `nonce`, `exp` de l'`id_token` (reçu directement du token endpoint en TLS :
   OIDC Core §3.1.3.7) ; complément par `userinfo` si les claims manquent ;
3. identifiant = `username_claim` (sinon `email`, sinon `sub`), groupes = `groups_claim`,
   mapping de rôle identique au LDAP.

URL de redirection à déclarer chez l'IdP : `https://<serveur>:7272/auth/oidc/callback`
(ou `redirect_url`). Exemple Authentik : application « OAuth2/OpenID Provider », type
*confidential*, scope `groups` mappé.

---

## 12. Journalisation et audit

| Source | Destination | Rétention |
|---|---|---|
| Serveur | stdout (journald / `docker logs`) **et** `log.dir/homeostat-server.AAAA-MM-JJ.log` | `retention_days` (30) fichiers |
| Agent Debian | journald + `/var/log/homeostat-agent/` | 14 fichiers |
| Agent Windows | `C:\ProgramData\Homeostat\logs\` | 14 fichiers |
| Sortie des jobs | table `jobs.output` (visible dans l'UI) | `history_days` (180) |
| Audit (qui a fait quoi) | table `audit_log` (UI → Journaux) + journal serveur | `history_days` |

* Niveau : `log.level` (`info` par défaut) ou variable `HOMEOSTAT_LOG` (filtre `tracing`,
  ex. `debug`, `homeostat_server=debug,info`).
* `log.json = true` produit du JSON (Loki, ELK, Graylog).
* Événements audités : connexions (réussies/échouées, méthode, IP), création/modification/suppression
  de hosts, groupes, politiques, utilisateurs, enrôlements, jobs manuels, déclenchements
  automatiques/planifiés, résultats de patch, réglages, double authentification, sauvegardes et restaurations,
  intégrations,
  réinitialisations en CLI.

---

## 13. Modèle de données (SQLite)

Fichier `<data_dir>/homeostat.db` (mode WAL, clés étrangères actives). Migrations embarquées
(`crates/server/migrations/`) appliquées automatiquement au démarrage.

SQLite n'accepte qu'une écriture à la fois. Toute transaction passe par `db::write` (`BEGIN IMMEDIATE`), qui prend le
verrou dès le début et attend son tour jusqu'à 15 s : une transaction ordinaire qui lit avant d'écrire serait refusée
aussitôt (`database is locked`). `clippy.toml` interdit `begin()`. Au-delà de 15 s, le serveur répond 503 et l'agent
(≥ 0.3.12) renvoie son inventaire après 3, 10 puis 30 s environ.

| Table | Contenu |
|---|---|
| `users` | comptes (local/ldap/oidc), hash argon2, rôle, désactivation, changement de mot de passe obligatoire, secret de double authentification (chiffré) et dernier code accepté |
| `recovery_codes` | empreintes des codes de secours restants |
| `user_groups`, `user_group_members`, `user_group_hosts` | groupes d'utilisateurs : droits par rubrique, membres, groupes de hosts concernés |
| `sessions` | hash du jeton, CSRF, expiration |
| `oidc_states` | state/nonce/verifier transitoires (15 min) |
| `groups` | groupes de hosts, avec leur couleur |
| `hosts` | id (UUID = CN du certificat), nom, OS déclaré, groupe, statut, jeton d'enrôlement (hash), empreinte du certificat, infos système, dernier contact, dernier créneau planifié, erreur de rafraîchissement des MAJ (et depuis quand), espace disque (`disks`, JSON), processeur et mémoire (`hardware`, JSON), fin de maintenance (`maintenance_until`), alertes déjà envoyées (`disk_low_notified`, `offline_notified`), adresse par laquelle l'agent joint le serveur (`via`), services ignorés (`ignored_units`), dépôts (`repos`, JSON), disques physiques (`smart`, JSON), scripts acceptés (`hooks`) |
| `packages` | inventaire installé (remplacé à chaque inventaire), `user_name` = compte pour une application Windows par utilisateur, page GitHub (`homepage`) et dépôt apt (`origin`) |
| `updates` | MAJ disponibles (remplacées à chaque inventaire), origine APT/winget, catégorie WU, `banned` = raison ou NULL, `held` = retenue par `apt-mark hold`, dépôt (`repo`), paquet source, failles corrigées (`cves`, JSON) |
| `containers` | conteneurs relevés : image, projet et service Compose, état, `banned`, `rejected` = version refusée |
| `contacts` | notifications (Paramètres) : moyen et réglages (secrets compris), événements, dernier envoi, dernière erreur |
| `integrations` | par service : activé, jeton chiffré, dernier contact, dernière erreur, attente demandée |
| `github_projects` | projets suivis : paquets, dernière version, ETag, prochaine vérification, version ignorée, version annoncée |
| `homeostat_release` | dernière version d'Homeostat publiée, dernier essai et raison d'un échec (une ligne) |
| `portainers` | adresse, clé chiffrée, empreinte acceptée, host et environnement, dernier contact, dernière erreur |
| `portainer_stacks`, `portainer_images` | stacks : état, raison de ne pas y toucher, automatique, ordre ; dernière empreinte de chaque image dans son registre |
| `hooks` | scripts et vérifications (`scope` = group/host, `scope_id`) |
| `cves` | listes de failles téléchargées : système, paquet ou KB, version corrigée, note, exploitée |
| `host_bans` | bannissements par host : motif, note, auteur, date |
| `policies` | politiques (`scope` = global/group/host, `scope_id`), dont `blocked` (catégories bannies) et `autoremove` |
| `jobs` | file + historique : type (`scan`, `upgrade`, `containers`, `reboot`, `repair`, `agent`, `check`, `disk_tools`), paramètres JSON, déclencheur, statut, horodatages, échéance `not_after`, sortie, erreur, MAJ appliquées, paquets supprimés, étapes horodatées (`steps`) ; pour Portainer, avancement du redéploiement |
| `alerts` | alertes ouvertes et résolues : host, type, gravité, message, job, dates, auteur de la résolution |
| `fleet_daily` | un relevé par jour : hosts, MAJ en attente, dont sécurité (courbe du dashboard) |
| `audit_log` | piste d'audit |
| `settings` | clé/valeur : jetons Zabbix et Homepage (empreintes), résumé hebdomadaire, obligation de double authentification, adresses de secours, réglage et état des sauvegardes (mot de passe : seulement la clé dérivée, chiffrée) |

---

## 14. Configuration du serveur

Fichier TOML (`/etc/homeostat/server.toml`, exemple complet commenté :
`packaging/server.toml.example`, ou `homeostat-server sample-config`).

Priorité : **valeurs par défaut < fichier < variables d'environnement**
`HOMEOSTAT_<SECTION>__<CLÉ>` (double `_`), ex. :

```bash
HOMEOSTAT_SERVER__PUBLIC_HOST=patch.corp.lan
HOMEOSTAT_WEB__TLS=off
HOMEOSTAT_AUTH__LDAP__ENABLED=true
HOMEOSTAT_SERVER__EXTRA_SANS='["10.0.0.5","patch"]'
```

Clés importantes :

| Clé | Défaut | Note |
|---|---|---|
| `server.web_listen` | `0.0.0.0:7272` | |
| `server.agent_listen` | `0.0.0.0:7171` | |
| `server.public_host` | hostname (FQDN injecté par le `.deb`) | **Nom/IP utilisé par les agents** : doit être résolu/joignable depuis eux |
| `server.extra_sans` | `[]` | Autres noms/IP du certificat 7171 |
| `server.public_agent_port` | `7171` | Si NAT/redirection |
| `server.public_url` | déduit | Utile derrière reverse proxy et pour OIDC |
| `server.data_dir` | `/var/lib/homeostat` | DB + PKI |
| `server.downloads_dir` | `/usr/share/homeostat/agents` | Agents distribués |
| `web.tls` | `self-signed` | `files` (+ `cert_file`/`key_file`) ou `off` |
| `agents.enroll_token_hours` | 24 | |
| `agents.offline_after_secs` | 180 | |
| `agents.job_timeout_minutes` | 240 | |
| `agents.retry_after_failure_minutes` | 60 | mode automatique |
| `agents.disk_min_free_mb` | 1024 | Debian : seuil d'alerte de `/` et `/var` |
| `agents.boot_min_free_mb` | 200 | Debian : seuil d'alerte de `/boot` (un noyau ≈ 70 Mo) |
| `agents.windows_min_free_mb` | 10240 | Windows : seuil par volume |
| `agents.reboot_timeout_minutes` | 15 | délai de retour après un redémarrage avant alerte |
| `log.*` | voir §12 | |
| `notify.webhook_url` | vide | événements : `job.success`, `job.failed`, `host.offline`, `host.online`, `host.disk_low`, `host.reboot_timeout`, `host.reboot_failed_units`, `host.rebooted`, `host.docker_missing`, `host.disk_failing`, `host.support` |
| `notify.on_failure` / `notify.on_success` | oui / non | patchs, système et conteneurs |
| `notify.on_host_events` | oui | hors ligne, de retour, disque presque plein, redémarrage, Docker introuvable |
| `integrations.github_api` | `https://api.github.com` | à changer seulement pour passer par un relais |
| `integrations.osv_url`, `integrations.kev_url`, `integrations.msrc_url` | adresses publiques | listes des failles ; à changer seulement pour passer par un relais |
| `notify.telegram_api` | `https://api.telegram.org` | à changer seulement pour un serveur Bot API hébergé chez soi |

Commandes CLI du serveur :

```
homeostat-server [--config FICHIER] run              # défaut
homeostat-server info                                # URL agents, empreinte CA, épinglages
homeostat-server reset-password [admin] [--password X]
homeostat-server reset-mfa [admin]                   # téléphone perdu
homeostat-server backup [-o DOSSIER]                 # sauvegarde chiffrée, à chaud
homeostat-server restore FICHIER.hbk                 # appliquée au prochain démarrage
homeostat-server sample-config > server.toml
homeostat-server healthcheck                         # utilisé par Docker
```

---

## 15. Déploiement : paquet Debian natif

```bash
sudo apt install ./homeostat-server_<version>-1_amd64.deb
```

Le `postinst` :

1. crée l'utilisateur système `homeostat` ;
2. crée `/var/lib/homeostat` et `/var/log/homeostat` (0750) ;
3. crée `/etc/homeostat/server.toml` s'il n'existe pas et y renseigne `public_host` avec le **FQDN** de la
   machine. Le fichier n'appartient pas à dpkg : une mise à jour ne le remplace jamais et ne pose aucune
   question ;
4. active et démarre `homeostat-server.service` (systemd durci : `ProtectSystem=strict`,
   `NoNewPrivileges`, etc.) ;
5. affiche l'URL et le **fichier** où lire le mot de passe admin initial (jamais le mot de passe : apt garde cette
   sortie dans ses journaux).

Le paquet serveur **embarque les agents** (`/usr/share/homeostat/agents/` : `.deb` et
binaire Linux en amd64 et arm64, `.exe` Windows, `install-agent.ps1`) : les commandes « Ajouter un host » fonctionnent
sans accès Internet.

Désinstallation : `apt remove homeostat-server` (données conservées) ;
`apt purge` supprime configuration, données, journaux et utilisateur.

---

## 16. Déploiement : Docker

```bash
# Éditer HOMEOSTAT_SERVER__PUBLIC_HOST dans docker-compose.yml
docker compose up -d --build
docker compose exec homeostat cat /data/initial-admin-password
```

* Image multi-étapes : compilation (serveur, agents Linux amd64 et arm64, agent Windows, `.deb`)
  puis runtime `debian:trixie-slim`, utilisateur non-root `homeostat` (uid 7272).
* Volume `/data` : base, PKI, journaux (`/data/logs`). **À sauvegarder** (§ 19).
* Ports publiés : `7272` (UI) et `7171` (agents).
* `HEALTHCHECK` intégré (`homeostat-server healthcheck`).
* Configuration avancée : monter un `server.toml` en lecture seule sur `/etc/homeostat/server.toml`
  ou utiliser les variables `HOMEOSTAT_*`.
* Conteneur durci dans `docker-compose.yml` : `no-new-privileges`, **toutes les capacités
  Linux retirées** (`cap_drop: ALL`, ports > 1024), **système de fichiers en lecture seule**
  hors `/data` et d'un `tmpfs` `/tmp`, `pids_limit`.
* Derrière un reverse proxy TLS (Traefik, Caddy, Nginx) : `HOMEOSTAT_WEB__TLS=off`,
  `HOMEOSTAT_SERVER__PUBLIC_URL=https://patch.corp.lan`, `HOMEOSTAT_WEB__SECURE_COOKIES=true`
  et l'IP du proxy dans `HOMEOSTAT_WEB__TRUSTED_PROXIES='["172.18.0.0/16"]'`. **Le port 7171 ne
  doit pas être terminé par le proxy** (mTLS de bout en bout) : publiez-le directement ou en TCP
  passthrough.

---

## 17. Installation des agents

### 17.1 Depuis l'interface (recommandé)

**Hosts → Ajouter un host** → nom, **Debian** ou **Windows**, groupe → copier la commande.

* Debian : exécuter en root/sudo. Le script installe le `.deb` (ou le binaire seul en repli),
  enrôle et démarre `homeostat-agent`. Prérequis : `curl`. L'architecture est détectée (amd64 ou arm64) ; si le
  serveur n'a pas l'agent correspondant, le script le dit et n'installe rien.
* Raspberry Pi : système **64 bits** (`dpkg --print-architecture` → `arm64`). En 32 bits (`armhf`), pas d'agent.
* Windows : coller dans **Windows PowerShell 5.1 en administrateur**. Installe dans
  `C:\Program Files\Homeostat`, verrouille `C:\ProgramData\Homeostat`, enrôle, crée et
  démarre le service `HomeostatAgent`.

### 17.2 Manuelle / déploiement de masse

Prendre le paquet dans la Release GitHub. Sur le serveur, `/downloads/*` ne répond qu'à un agent
enrôlé, à un administrateur connecté (page **Paramètres**), ou pendant qu'un host attend son agent
(après **Ajouter** ou **Réenrôler**).

```bash
# Debian
apt install ./homeostat-agent_<version>-1_amd64.deb     # ou _arm64.deb
homeostat-agent enroll --server https://patch.corp.lan:7171 --token <JETON> --ca-fingerprint sha256:<…>
systemctl enable --now homeostat-agent
```

```powershell
# Windows (admin) — hors ligne avec un exe local
. .\install-agent.ps1
Install-HomeostatAgent -Server https://patch.corp.lan:7171 -Token <JETON> -CaFingerprint sha256:<…> -ExePath .\homeostat-agent-windows-amd64.exe
```

Ansible/GPO : créer les hosts via l'API (`POST /api/hosts`), récupérer `enroll.token`, puis
lancer `enroll` sur chaque machine.

### 17.3 Réenrôlement / désinstallation

* Réenrôler : fiche host → *Réenrôler* → relancer la commande (l'option `--force` est incluse).
* Désinstaller : Debian `apt purge homeostat-agent` ; Windows `Uninstall-HomeostatAgent`
  (après `. .\install-agent.ps1`) ou `homeostat-agent.exe service uninstall`.
  Puis supprimer le host dans l'UI (révocation).

---

## 18. Build, CI et releases

Prérequis : `rustup`, `mingw-w64`, `gcc-aarch64-linux-gnu`, `libc6-dev-arm64-cross`, `cargo install cargo-deb`. La version de Rust est **fixée** par
`rust-toolchain.toml` (`rustup` l'installe tout seul, cibles Windows et arm64 comprises) et répétée dans le
`Dockerfile` ; la CI refuse deux versions différentes. Elle ne change que par un commit : la 0.3.6,
compilée par un Rust 1.101.0 arrivé entre deux Releases, a donné un agent Windows qui plante au
démarrage.

```bash
cargo test --workspace                     # tests unitaires (parseurs apt/winget, créneaux, rôles…)
sudo -E cargo test -p homeostat-agent -- --ignored systemd_   # test réel sous systemd (root, modifie dpkg)
cargo run -p homeostat-server -- --config dev.toml run
cargo build -p homeostat-agent --target x86_64-pc-windows-gnu
bash packaging/build-release.sh            # → dist/*.deb, dist/agents/*, SHA256SUMS
```

La Release et l'image Docker se compilent sous **Debian 12** : un agent lié à une glibc plus récente ne démarre pas
sur Debian 12. `build-agents.sh` refuse un agent qui demande plus que la glibc 2.36.

GitHub Actions :

* **ci.yml** (push/PR) : tests, clippy `-D warnings` (Linux et cible Windows), contrôle syntaxique des
  scripts, et **test réel sous systemd** (runner Ubuntu, root) : un patch lancé dans son unité,
  processus « agent » tué en plein postinst, reprise → paquet installé, sortie complète, vrai code
  de sortie (succès puis échec de postinst).
  **Essai réel sous Windows** (`windows-latest`, `packaging/tests/agent-windows.ps1`) : serveur local,
  commande d'installation de l'interface, mise à jour depuis une version publiée, et quatre échecs
  provoqués (exe illisible, exe qui plante, service qui ne démarre pas, jeton refusé) après lesquels
  l'ancien agent doit tourner. Ce script installe et désinstalle le service : machine jetable uniquement.
  **Essai réel sous Linux** (`packaging/tests/agent-linux.sh`, runners amd64 et **arm64** avec systemd) : serveur sans
  agent pour l'architecture, commande d'installation de l'interface, inventaire, scan, patch, redémarrage du service,
  réinstallation, binaire seul. Machine jetable uniquement, là aussi.
* **docker.yml** (quand le Dockerfile ou les agents changent) : construit l'image, sans la publier, et vérifie que le
  serveur démarre avec tous les agents.
* **release.yml** : après une CI verte sur `main`, si la version de `Cargo.toml` n'a pas encore de tag
  (ou sur un tag `v*` poussé à la main) : `build-release.sh`, puis l'exe obtenu est lancé sous Windows et les agents
  Linux sont installés sur Debian 12 et 13, en amd64 et arm64, puis seulement tag `v<version>` et publication d'une **GitHub Release** (debs,
  exe Windows, binaire Linux, `install-agent.ps1`, sommes SHA-256). **Aucune image n'est publiée sur un registre** : l'image Docker est
  construite localement (`docker compose up -d --build`, tag `homeostat:local`).

Publier une version :

Incrémenter `workspace.package.version` dans `Cargo.toml` (et `Cargo.lock`), décrire la version dans
`CHANGELOG.md` et `CHANGELOG.fr.md` (section `## <version>`, exigée par la CI dans les deux et reprise dans la Release,
anglais puis français), pousser sur `main` :
le tag et la Release sont créés automatiquement une fois la CI verte. Seul le dernier commit de `main` est publié. Pendant une
publication, ne rien pousser qui touche `.github/workflows` : GitHub refuserait le tag. Un tag `v*` poussé à la main
fonctionne aussi. Les tags créés par le workflow (jeton `GITHUB_TOKEN`) ne relancent pas
d'autres workflows : la construction se fait dans le même workflow. Corriger une ancienne section de
l'un de ces deux fichiers met aussi à jour la description de la Release correspondante.

---

## 19. Exploitation : sauvegarde, mise à jour, dépannage

### Sauvegarde

**Paramètres → Sauvegarde de la configuration** (admin) : mot de passe, heure, dossier, nombre de fichiers gardés
(14 par défaut). Un fichier `homeostat-<serveur>-<date>.hbk` contient la base, toute la PKI et `server.toml` : assez
pour reconstruire le serveur **sans réenrôler un seul agent**.

* **Chiffré et authentifié** : clé argon2id (64 Mio, 3 passes), ChaCha20-Poly1305. Un fichier tronqué ou modifié est
  refusé. **Mot de passe perdu = sauvegardes inutilisables** : le noter ailleurs que sur le serveur. Le changer ne
  touche pas les fichiers déjà faits.
* **Dossier** : `<data_dir>/backups` par défaut, modifiable. Sur le même disque que le serveur, l'interface le
  signale : préférer un partage monté (NFS, SMB), ou télécharger un fichier de temps en temps.
  * Paquet Debian : le service ne peut écrire que dans `/mnt`, `/media`, `/srv`, `/backup` et `/var/backups` en plus de
    ses données, et le dossier doit appartenir à `homeostat`. Pour un autre emplacement, `systemctl edit
    homeostat-server` et `ReadWritePaths=`.
  * Docker : monter le dossier dans le conteneur (exemple dans `docker-compose.yml`), propriétaire `7272:7272`.
* **Partage non monté** : un fichier témoin (`.homeostat-dossier-…`) est posé dans le dossier choisi. S'il manque, la
  sauvegarde échoue et rien n'est écrit : sans lui, elle irait sur le disque du serveur, dans le point de montage
  vide. Monter le partage **avant** de régler le dossier. Disque remplacé ou dossier vidé : enregistrer de nouveau les
  réglages et confirmer.
  * Dossier réglé en 0.3.4, sans témoin : repris s'il est sur un autre disque que le serveur, ou s'il contient des
    sauvegardes de ce serveur. Dans ce second cas, une notification part une fois : la 0.3.4 a pu les écrire là
    faute de partage.
* Serveur arrêté à l'heure prévue : la sauvegarde se fait à son retour. Un échec envoie une notification (*Sauvegarde
  en échec*), avec un rappel par jour tant qu'il dure, et se voit dans `/api/monitoring`.
* La rotation ne supprime que les fichiers de **ce** serveur : plusieurs peuvent partager un dossier.

### Restauration

Dans l'interface, *Restaurer* un fichier de la liste ou *Importer une sauvegarde* : le fichier est vérifié, puis son
contenu est montré (date, version, hosts, comptes, hosts à réenrôler) et la confirmation demandée. La configuration
actuelle est alors **remplacée** et le serveur redémarre seul.

* L'état remplacé est gardé dans `<data_dir>/before-restore-<date>/` ; le supprimer une fois tout vérifié.
* `server.toml` n'est jamais remplacé. Celui de la sauvegarde, s'il diffère, est posé en `<data_dir>/server.toml.restored`
  (il peut contenir des mots de passe : le supprimer après usage).
* Sessions fermées, jobs en cours de la sauvegarde annulés. Une sauvegarde d'une version **plus récente** est refusée.
* Sur une machine neuve : installer la même version ou une plus récente, reprendre la même adresse (`public_host`), puis
  importer. En ligne de commande :

```bash
sudo -u homeostat homeostat-server restore /mnt/nas/homeostat-srv-20270101-010000.hbk
sudo systemctl restart homeostat-server
```

`-u homeostat` : sur un partage NFS, root n'a en général pas accès au dossier (`root_squash`). De même pour
`sudo -u homeostat homeostat-server backup`.

### Mise à jour du serveur

`apt install ./homeostat-server_<nouvelle>.deb` (migrations automatiques, service redémarré) ou
`git pull && docker compose up -d --build` (image reconstruite localement, volume `/data` conservé).

Vers 0.3.0 seulement, dpkg pose une question sur `server.toml`, ou s'arrête sans terminal (`end of file on
stdin at conffile prompt`). Passer directement à la 0.3.1 ou plus : elle termine aussi une mise à jour restée
bloquée, et garde le fichier en place.

### Mise à jour des agents

À partir d'un agent 0.3.10 : « Mettre à jour l'agent » sur la fiche du host, ou dans la sélection de la page Hosts
(§ 7.5). Avant, ou si l'agent ne répond plus :

* **Debian** : installer le nouvel agent **seul**, avant de patcher :
  `apt install ./homeostat-agent_<version>_amd64.deb` (ou `dpkg -i`). Le service redémarre ; un job
  en cours est repris.
  > **0.1.0 → 0.1.1 et suivantes : ne pas laisser un patch mettre l'agent à jour.** Pendant ce patch,
  > c'est l'ancien code 0.1.0 (`systemd-run --pipe`) qui pilote dpkg : le postinst de l'agent
  > redémarre le service, le tube se ferme et dpkg est tué en pleine configuration (machine à
  > réparer). Installer d'abord la 0.1.1 avec `apt install` / `dpkg -i`, puis patcher.
* **Windows** : lancer une nouvelle commande d'installation (*Réenrôler*, ou `install-agent.ps1`) ; la configuration et le
  certificat sont conservés. Le nouvel exe est d'abord essayé (`--version`) à côté de l'ancien, sans
  arrêter le service. Si la suite échoue (jeton expiré, service qui ne démarre pas…), l'ancien exe est
  remis et son service relancé.
* **0.2.0** : l'ordre serveur / agents n'a pas d'importance. Seul le journal en direct demande des
  agents 0.2.0.
* **0.3.0** : l'ordre n'a pas d'importance non plus. Les conteneurs demandent des agents 0.3.0 ; sur un
  agent plus ancien, l'onglet le dit et rien n'est envoyé.
* **0.3.1** : les corrections de conteneurs, d'apt et de Windows Update sont dans l'agent, le mettre à jour aussi.
* **0.3.2** : un job perdu n'est détecté qu'avec un serveur et un agent 0.3.2.
* **0.3.4** : l'adresse de secours (IP) demande un agent 0.3.4.
* **0.3.5** à 0.3.9 : rien à faire sur les agents 0.3.4, sauf mention dans `CHANGELOG.fr.md`.
* **0.3.10** : mettre les agents à jour, une dernière fois à la main.
* **0.3.11**, **0.3.12** : rien à faire sur les agents 0.3.10.
* **0.3.13** : processeur et mémoire demandent un agent 0.3.13.
* **0.3.14** : dépôts, failles Debian, scripts, vérifications et santé des disques demandent un agent 0.3.14. Le serveur
  télécharge les listes de failles par défaut (plus depuis la 0.3.15).
* **0.3.15** : redémarrage des conteneurs LXC, `smartmontools` et disques virtuels demandent un agent 0.3.15. Failles (CVE)
  à réactiver si vous les utilisiez.

### Dépannage

| Symptôme | Cause probable / action |
|---|---|
| Agent « empreinte de la CA inattendue » | Mauvais serveur, proxy TLS intercepteur, ou CA régénérée : vérifier `homeostat-server info` |
| Agent `403 agent inconnu ou révoqué` | Host supprimé ou réenrôlé ailleurs : *Réenrôler* et relancer la commande |
| Agent `jeton d'enrôlement expiré/invalide` | Jeton déjà utilisé ou > 24 h (`enroll_token_hours`) : *Réenrôler* pour en générer un nouveau |
| `curl: (22) … 404`, ou `(404)` sous Windows, à l'installation | Aucun host n'attend d'agent : le jeton a expiré ou a déjà servi (§ 5.2). *Réenrôler*, puis la nouvelle commande |
| `curl: (90) SSL: public key does not match pinned public key` | La commande vient d'un autre serveur, ou `server.key` a changé : régénérer la commande dans l'UI |
| Host « Hors ligne » | `systemctl status homeostat-agent` / service Windows ; pare-feu sur 7171 ; `public_host` résolu depuis l'agent ? |
| Debian : `apt-get update a échoué` (avertissement) | Dépôt injoignable/clé GPG : voir le journal du job, `apt-get update` à la main |
| Debian : verrou dpkg ou `/var/lib/apt/lists/lock` | `unattended-upgrades` ou un autre apt en cours : l'agent attend jusqu'à 10 min |
| « déjà enrôlée » | Commande d'installation rejouée. Même machine : rien n'est changé, l'installation continue (code 0). Autre machine : ajouter un host, ou *Réenrôler* |
| « Redémarrage non confirmé » | Machine bloquée au démarrage (console de l'hyperviseur), ou redémarrage annulé (`shutdown -c`) |
| Accents cassés à l'installation Windows (`Ã©`) | Commande générée avant 0.1.2 : `DownloadString` décodait le script en ANSI. Régénérer la commande dans l'UI (elle force UTF-8 : `$wc.Encoding=[Text.Encoding]::UTF8`) |
| Patch planifié resté « envoyé » ~10 min après une coupure (serveur < 0.1.2) | Ancienne attente du host restée ouverte côté serveur : corrigé en 0.1.2 (une seule attente par host) |
| Windows : `winget introuvable` | App Installer absent (Server ≤ 2019, images LTSC) ; WU continue de fonctionner |
| Windows : erreur WUA `0x8024402C` / `0x80072EE2` | Accès Windows Update/WSUS (proxy, GPO) |
| Patch planifié non déclenché | Vérifier fuseau horaire, jours, la fenêtre de 59 min, et que le host est `active` |
| Conteneur « Non vérifié » | Registre injoignable, limite de demandes atteinte ou image privée : `sudo docker login <registre>` sur la machine |
| Installation : « pas d'agent pour … sur ce serveur » | Serveur antérieur à l'arm64 : le mettre à jour. `armhf` : système 32 bits, non pris en charge |
| Version « non vérifiée » à côté du logo | Cliquer dessus : la raison s'affiche. Le plus souvent, le serveur ne joint pas `api.github.com` en HTTPS |
| `scan en échec : HTTP 500: erreur interne (base de données)`, journal `database is locked` | Scans de plusieurs hosts arrivés ensemble (serveur < 0.3.12) : relancer le scan, mettre le serveur à jour |
| Intégration GitHub : « injoignable » | Le serveur doit joindre `api.github.com` en HTTPS |
| Zabbix : `401` sur `homeostat.status` | Jeton remplacé ou révoqué : remettre le nouveau dans `{$HOMEOSTAT.TOKEN}` |
| Mot de passe admin perdu | `homeostat-server reset-password admin` |
| Code de double authentification toujours refusé | Heure du serveur ou du téléphone décalée de plus de 30 s (`timedatectl`). Téléphone perdu : code de secours, ou `homeostat-server reset-mfa admin` |
| Sauvegarde : `Read-only file system` | Dossier hors de ceux ouverts au service, ou volume Docker pas monté : voir *Sauvegarde* |
| Sauvegarde : `accès refusé`, `Permission denied` | `chown homeostat:homeostat <dossier>` (Docker : `7272:7272`). En ligne de commande sur un partage NFS : `sudo -u homeostat homeostat-server …` |
| Sauvegarde : `partage non monté, ou dossier vidé` | Monter le partage (`findmnt -T <dossier>`). Disque remplacé : enregistrer de nouveau les réglages |
| Sauvegarde : `ce n'est pas le dossier déjà utilisé` | Un partage est monté, mais ce n'est pas celui d'avant, ou il a été vidé. Si c'est le bon : enregistrer de nouveau les réglages |
| 0.3.4 : le service ne démarre plus, `restauration de la sauvegarde … Permission denied` | Reste d'un `restore` refusé : `sudo rm -rf /var/lib/homeostat/restore`, puis redémarrer le service. Corrigé en 0.3.5 |
| Host joint par l'IP au lieu du nom | Le nom ne se résout pas depuis cette machine ; l'agent y revient seul quand il répond |

Diagnostic agent hors serveur : `homeostat-agent inventory --refresh` (JSON complet),
`homeostat-agent status`, `homeostat-agent check` (le serveur répond-il à cet agent ?),
`HOMEOSTAT_LOG=debug homeostat-agent run`.

---

## 20. Limites connues et feuille de route

Limites actuelles :

* Le blocage anti-bruteforce est **en mémoire** : remis à zéro au redémarrage du serveur.
* Double authentification par application seulement (pas de clé de sécurité FIDO2/WebAuthn).
* La CA interne n'a pas de rotation automatique (validité 20 ans) ; la révocation reste par
  suppression du host (pas de CRL/OCSP, inutile avec la liste blanche d'empreintes).
* Agents Linux **amd64** et **arm64** seulement (pas de Raspberry Pi en 32 bits), agent Windows et serveur en amd64.
* Mise à jour des agents à la demande seulement, jamais automatique.
* Failles : les MAJ de winget et des dépôts autres que Debian n'en portent pas.
* Pas de fenêtre de maintenance avec heure de fin ni de déploiement par vagues (canary).
* Conteneurs : Docker Compose sous Debian seulement (ni Swarm, ni Podman, ni Docker Desktop sous Windows).
* Portainer : stacks Docker Compose déployées depuis Git seulement.
* LDAP/OIDC configurés par fichier (pas encore depuis l'UI).
* Pas de rapport PDF ni de métriques Prometheus. L'export CSV porte sur la liste des hosts.

Suggestions d'évolution (par priorité) :

1. **Mise à jour automatique des agents**, une fois celle à la demande éprouvée.
2. **Instantané** Proxmox/VMware avant patch.
3. **Vagues / canary** : patcher d'abord un sous-groupe, attendre N heures sans échec, puis le reste.
4. **Fenêtres de maintenance** (début/fin) et report automatique.
5. **Score de risque** par host.
6. Rapport **PDF** de conformité, endpoint **/metrics** Prometheus.
7. Support **Ubuntu** et **RHEL/dnf**, paquet **MSI** signé pour GPO/Intune.
8. Haute disponibilité : PostgreSQL en option.
