#!/usr/bin/env bash
# =============================================================================
#  Patchwarden — installation de l'agent sur Debian
#  Servi par le serveur sur https://<serveur>:7171/install.sh
#  Usage (commande générée par l'interface, menu Hosts → Ajouter) :
#    curl -fsSL -k --pinnedpubkey 'sha256//…' https://srv:7171/install.sh \
#      | sudo bash -s -- --server https://srv:7171 --token XXX --ca-fingerprint sha256:… --pin 'sha256//…'
# =============================================================================
set -euo pipefail

SERVER="" TOKEN="" CAFP="" PIN=""
while [ $# -gt 0 ]; do
  case "$1" in
    --server) SERVER="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --ca-fingerprint) CAFP="$2"; shift 2 ;;
    --pin) PIN="$2"; shift 2 ;;
    *) echo "option inconnue: $1" >&2; exit 2 ;;
  esac
done

log() { printf '\033[1;34m[patchwarden]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[patchwarden] ERREUR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "exécuter en root (sudo)"
[ -n "$SERVER" ] && [ -n "$TOKEN" ] && [ -n "$CAFP" ] || die "--server, --token et --ca-fingerprint sont requis"
command -v curl >/dev/null || die "curl est requis (apt-get install curl)"
if [ -r /etc/os-release ]; then . /etc/os-release; fi
[ "${ID:-}" = "debian" ] || [ "${ID_LIKE:-}" = "debian" ] || log "attention : OS ${PRETTY_NAME:-inconnu} (cible supportée : Debian 13)"

ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
CURL=(curl -fsSL --retry 3)
if [ -n "$PIN" ]; then
  # Certificat interne : on épingle la clé publique du serveur au lieu d'une CA publique.
  CURL+=(-k --pinnedpubkey "$PIN")
fi

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

log "téléchargement de l'agent ($ARCH) depuis $SERVER"
if "${CURL[@]}" -o "$TMP/patchwarden-agent.deb" "$SERVER/downloads/patchwarden-agent_${ARCH}.deb"; then
  log "installation du paquet"
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$TMP/patchwarden-agent.deb" >/dev/null
else
  log "paquet .deb indisponible, installation du binaire seul"
  "${CURL[@]}" -o "$TMP/patchwarden-agent" "$SERVER/downloads/patchwarden-agent-linux-${ARCH}" \
    || die "aucun binaire agent disponible sur le serveur (voir docs/TECHNIQUE.md, section téléchargements)"
  install -m 0755 "$TMP/patchwarden-agent" /usr/bin/patchwarden-agent
  install -d -m 0755 /etc/patchwarden
  install -d -m 0700 /var/lib/patchwarden-agent /var/log/patchwarden-agent
  cat > /etc/systemd/system/patchwarden-agent.service <<'UNIT'
[Unit]
Description=Patchwarden Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/patchwarden-agent run
Restart=always
RestartSec=10
KillMode=process
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
fi

log "enrôlement auprès du serveur"
/usr/bin/patchwarden-agent enroll --force --server "$SERVER" --token "$TOKEN" --ca-fingerprint "$CAFP"

systemctl enable patchwarden-agent >/dev/null 2>&1 || true
systemctl restart patchwarden-agent
sleep 2
if systemctl is-active --quiet patchwarden-agent; then
  log "agent installé et démarré ✔  (journaux : journalctl -u patchwarden-agent, /var/log/patchwarden-agent/)"
else
  die "le service ne démarre pas : journalctl -u patchwarden-agent -n 50"
fi
