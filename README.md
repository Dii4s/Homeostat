# Patchwarden

Gestion centralisée des mises à jour pour parcs **Debian 13** et **Windows**, écrite en **Rust**.

- Agents légers (binaire unique) qui remontent **paquets / applications installées** et **mises à jour disponibles** (apt, Windows Update, winget)
- Patch **instantané**, **planifié** (jours + heure + fuseau) ou **manuel**, par **host** ou **groupe**
- Interface web (port **7272**) : Dashboard, Hosts, Groupes, Planification, Logiciels, Jobs, Journaux, Utilisateurs
- Canal agents **mTLS** (port **7171**) avec CA interne et enrôlement par jeton à usage unique
- Authentification **locale**, **LDAP / Active Directory**, **OIDC**
- Déploiement **Docker** ou **paquet `.deb` natif** (le service se crée tout seul)
- Journaux fichiers à rotation, audit complet, sortie de chaque job, webhooks

📘 **Toute la documentation technique : [`docs/TECHNIQUE.md`](docs/TECHNIQUE.md)**

## Démarrage rapide

### Docker

```bash
# adapter PATCHWARDEN_SERVER__PUBLIC_HOST dans docker-compose.yml (nom/IP joignable par les agents)
docker compose up -d --build
docker compose logs patchwarden | grep "mot de passe initial"
```

### Paquet Debian

```bash
sudo apt install ./patchwarden-server_0.1.0-1_amd64.deb
# URL + identifiants admin affichés à la fin de l'installation
```

Puis ouvrir `https://<serveur>:7272` → **Hosts → Ajouter un host** → choisir **Debian** ou **Windows** →
exécuter la commande affichée sur la machine.

## Développement

```bash
cargo test --workspace
cargo run -p patchwarden-server -- --config dev.toml run
bash packaging/build-release.sh   # debs + agents (Linux/Windows) dans dist/
```
