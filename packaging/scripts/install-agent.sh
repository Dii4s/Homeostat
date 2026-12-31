#!/usr/bin/env bash
# =============================================================================
#  Homeostat — installation de l'agent sur Debian
#  Servi par le serveur sur https://<serveur>:7171/install.sh
#  Usage (commande générée par l'interface, menu Hosts → Ajouter) :
#    curl -fsSL -k --pinnedpubkey 'sha256//…' https://srv:7171/install.sh \
#      | $([ $(id -u) = 0 ] || echo sudo) bash -s -- --server https://srv:7171 --token XXX --ca-fingerprint sha256:… --pin 'sha256//…'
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

log() { printf '\033[1;34m[homeostat]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[homeostat] ERREUR:\033[0m %s\n' "$*" >&2; exit 1; }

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

# 0 : téléchargé ; 1 : absent de ce serveur ; autre problème : arrêt.
fetch() {
  local code
  code="$("${CURL[@]}" -w '%{http_code}' -o "$TMP/$1" "$SERVER/downloads/$2" 2>"$TMP/err")" && return 0
  [ "$code" = 404 ] && return 1
  die "téléchargement de $2 impossible : $(tail -n1 "$TMP/err")"
}

log "téléchargement de l'agent ($ARCH) depuis $SERVER"
if fetch homeostat-agent.deb "homeostat-agent_${ARCH}.deb"; then
  log "installation du paquet"
  # --reinstall : dpkg peut déjà tenir cette version pour installée (retour en arrière de l'agent).
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q --reinstall --allow-downgrades "$TMP/homeostat-agent.deb" >/dev/null
else
  if ! fetch homeostat-agent "homeostat-agent-linux-${ARCH}"; then
    KNOWN="$("${CURL[@]}" "$SERVER/api/v1/downloads" 2>/dev/null | grep -o 'homeostat-agent_[a-z0-9]*\.deb' | sed 's/.*_//; s/\.deb//' | sort -u | paste -sd' ' || true)"
    die "pas d'agent pour $ARCH sur ce serveur (il a : ${KNOWN:-aucun agent Linux}). Mettre le serveur Homeostat à jour, ou voir docs/TECHNIQUE.md, section 17."
  fi
  log "paquet .deb indisponible, installation du binaire seul"
  install -m 0755 "$TMP/homeostat-agent" /usr/bin/homeostat-agent
  install -d -m 0755 /etc/homeostat
  install -d -m 0700 /var/lib/homeostat-agent /var/log/homeostat-agent
  cat > /etc/systemd/system/homeostat-agent.service <<'UNIT'
[Unit]
Description=Homeostat Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/homeostat-agent run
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
# Jeton passé par variable d'environnement : absent de la liste des processus.
HOMEOSTAT_ENROLL_TOKEN="$TOKEN" /usr/bin/homeostat-agent enroll --force --server "$SERVER" --ca-fingerprint "$CAFP"

systemctl enable homeostat-agent >/dev/null 2>&1 || true
systemctl restart homeostat-agent
sleep 2
if systemctl is-active --quiet homeostat-agent; then
  log "agent installé et démarré ✔  (journaux : journalctl -u homeostat-agent, /var/log/homeostat-agent/)"
else
  die "le service ne démarre pas : journalctl -u homeostat-agent -n 50"
fi
