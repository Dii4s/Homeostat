#!/usr/bin/env bash
# =============================================================================
#  Essai réel de l'agent et de install-agent.sh sous Linux avec systemd, en root.
#  Lancé par la CI en amd64 et en arm64 ; MACHINE JETABLE UNIQUEMENT : installe et
#  désinstalle le service homeostat-agent, et ajoute un dépôt apt.
#    agent-linux.sh <dossier des agents> <serveur compilé pour cette machine> <agent d'une version antérieure>
# =============================================================================
set -euo pipefail
AGENTS="$(realpath "$1")" SERVER="$(realpath "$2")" ANCIEN="$(realpath "$3")"
ARCH="$(dpkg --print-architecture)"
PKG=homeostat-essai
[ "$(id -u)" = 0 ] || { echo "exécuter en root" >&2; exit 2; }
[ ! -e /usr/bin/homeostat-agent ] || { echo "un agent est déjà installé ici : essai refusé" >&2; exit 2; }

W="$(mktemp -d)"; chmod 755 "$W"
step() { printf '\n== %s\n' "$*"; }
ok() { echo "  ok  $*"; }
fail() { echo "ÉCHEC : $*" >&2; exit 1; }
# is <attendu> <obtenu> <quoi>
is() { [ "$1" = "$2" ] && ok "$3 : $2" || fail "$3 : $2 au lieu de $1"; }

SRV_PID=
finish() {
  local code=$?
  if [ $code -ne 0 ]; then
    tail -n 25 "$W/server.txt" || true
    journalctl -u homeostat-agent -n 40 --no-pager || true
  fi
  [ -z "$SRV_PID" ] || kill "$SRV_PID" 2>/dev/null || true
  apt-get purge -y -q homeostat-agent "$PKG" >/dev/null 2>&1 || true
  rm -rf "$W" "/etc/apt/sources.list.d/$PKG.list"
  exit $code
}
trap finish EXIT

# --- Serveur local ------------------------------------------------------------
mkdir "$W/data" "$W/log" "$W/agents"
start_server() {
  HOMEOSTAT_CONFIG="$W/absent.toml" HOMEOSTAT_SERVER__DATA_DIR="$W/data" HOMEOSTAT_SERVER__DOWNLOADS_DIR="$W/agents" \
    HOMEOSTAT_SERVER__PUBLIC_HOST=localhost HOMEOSTAT_SERVER__WEB_LISTEN=127.0.0.1:7272 HOMEOSTAT_WEB__TLS=off \
    HOMEOSTAT_LOG__DIR="$W/log" "$SERVER" run >>"$W/server.txt" 2>&1 &
  SRV_PID=$!
  for _ in $(seq 60); do curl -fsS http://127.0.0.1:7272/healthz >/dev/null 2>&1 && return; sleep 1; done
  fail "le serveur ne démarre pas"
}
start_server
API=http://127.0.0.1:7272/api CSRF=
api() { # méthode chemin [corps]
  curl -fsS -b "$W/jar" -c "$W/jar" -H "x-csrf-token: $CSRF" -H 'content-type: application/json' -X "$1" "$API$2" ${3:+-d "$3"}
}
login() { CSRF= ; CSRF="$(api POST /auth/login "$(jq -n --arg p "$1" '{username:"admin",password:$p}')" | jq -r .csrf)"; }
host() { api GET "/hosts/$ID" | jq -r ".host | $1"; }
# Attend que <commande> réponde <attendu>, jusqu'à <secondes>.
wait_for() { # attendu secondes quoi commande…
  local want="$1" n="$2" what="$3" got=; shift 3
  for _ in $(seq "$n"); do got="$("$@" 2>/dev/null || true)"; [ "$got" = "$want" ] && { ok "$what : $got"; return; }; sleep 1; done
  fail "$what : $got au lieu de $want après $n s"
}
finished() { api GET "/jobs/$1" | jq -r .status; }
job() { # corps → identifiant
  api POST "/hosts/$ID/actions" "$1" | jq -r .job_id
}
seen_since() { [ "$(date -d "$(host .last_seen)" +%s)" -gt "$SINCE" ] && echo oui || echo non; }
install_agent() { set +e; OUT="$(bash -c "${CMD/sudo bash/bash}" 2>&1)"; CODE=$?; set -e; echo "$OUT" | sed 's/^/  | /'; }

FIRST="$(cat "$W/data/initial-admin-password")"
login "$FIRST"
api POST /me/password "$(jq -n --arg c "$FIRST" '{current:$c,new:"Essai-linux-42-ok"}')" >/dev/null
login Essai-linux-42-ok
R="$(api POST /hosts '{"name":"essai-linux","os":"debian"}')"
ID="$(jq -r .host.id <<<"$R")" CMD="$(jq -r '.enroll.commands[0].debian' <<<"$R")"

step "Serveur sans agent pour $ARCH"
cp "$AGENTS/homeostat-agent_amd64.deb" "$W/agents/homeostat-agent_autre.deb"
install_agent
[ $CODE -ne 0 ] || fail "l'installation aurait dû échouer"
grep -q "pas d'agent pour $ARCH sur ce serveur (il a : autre)" <<<"$OUT" || fail "message peu clair"
[ ! -e /usr/bin/homeostat-agent ] && ok "message clair, rien n'est installé"
rm "$W/agents/homeostat-agent_autre.deb"

step "Installation par la commande de l'interface ($ARCH)"
cp "$AGENTS/homeostat-agent_$ARCH.deb" "$AGENTS/homeostat-agent-linux-$ARCH" "$W/agents/"
install_agent
is 0 $CODE "code de l'installation"
is active "$(systemctl is-active homeostat-agent)" "service"
VERSION="$(homeostat-agent --version | cut -d' ' -f2)"
wait_for "$VERSION" 60 "version vue par le serveur" host .agent_version
wait_for true 180 "inventaire reçu" host '.last_inventory_at != null'
is "$(uname -m)" "$(host .arch)" "architecture"
is "$(uname -r)" "$(host .kernel)" "noyau"
is "$(nproc --all)" "$(host '.hardware | fromjson | .threads')" "threads du processeur"
is "$(awk '/^MemTotal/ { print $2 * 1024 }' /proc/meminfo)" "$(host '.hardware | fromjson | .memory_bytes')" "mémoire"
echo "  $(host .hardware)"
[ "$(host .package_count)" -gt 100 ] && ok "$(host .package_count) paquets"
echo "  redémarrage requis : $(host .reboot_required) ; services en échec : $(host .failed_units)"

step "Scan, puis patch d'un paquet"
mkdir "$W/repo"
build() {
  mkdir -p "$W/$1/DEBIAN"; chmod -R 755 "$W/$1"
  printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: essai <essai@localhost>\nDescription: essai\n' "$PKG" "$1" > "$W/$1/DEBIAN/control"
  dpkg-deb -b "$W/$1" "$W/repo/${PKG}_$1_all.deb" >/dev/null
}
index() { (cd "$W/repo" && dpkg-scanpackages -m . 2>/dev/null > Packages); }
build 1.0; index
echo "deb [trusted=yes] file:$W/repo ./" > "/etc/apt/sources.list.d/$PKG.list"
dpkg -i "$W/repo/${PKG}_1.0_all.deb" >/dev/null
build 1.1; index
J="$(job '{"action":"scan"}')"
wait_for success 240 "scan" finished "$J"
is 1.1 "$(api GET "/hosts/$ID/updates" | jq -r --arg p "$PKG" '.[] | select(.name==$p) | .new_version')" "mise à jour trouvée"
J="$(job "$(jq -n --arg p "$PKG" '{action:"upgrade",only:[$p],reboot:"never"}')")"
wait_for success 300 "patch" finished "$J"
is 1.1 "$(dpkg-query -W -f '${Version}' "$PKG")" "version installée"

step "Redémarrage du service"
SINCE="$(date +%s)"; systemctl restart homeostat-agent
wait_for oui 60 "contact après le redémarrage" seen_since

step "Scan non remis : renvoyé dès le retour du serveur"
newer_inventory() { [ "$(date -d "$(host .last_inventory_at)" +%s)" -gt "$SINCE" ] && echo oui || echo non; }
lost_scan() { journalctl -u homeostat-agent --since "@$SINCE" --no-pager | grep -q "scan périodique" && echo oui || echo non; }
kill "$SRV_PID"; wait "$SRV_PID" 2>/dev/null || true
if grep -q "closed pool" "$W/server.txt"; then fail "erreurs de base à l'arrêt du serveur"; fi
SINCE="$(date +%s)"; systemctl restart homeostat-agent
wait_for oui 180 "scan perdu pendant l'arrêt" lost_scan
start_server
wait_for oui 150 "inventaire reçu, sans attendre l'intervalle" newer_inventory

step "Même commande relancée par-dessus"
SINCE="$(date +%s)"; install_agent
is 0 $CODE "code de l'installation"
is active "$(systemctl is-active homeostat-agent)" "service"
wait_for oui 60 "contact après la réinstallation" seen_since

# --- Mise à jour depuis l'interface -------------------------------------------
OLD="$("$ANCIEN" --version | cut -d' ' -f2)"
make_old() { install -m 755 "$ANCIEN" /usr/bin/homeostat-agent; systemctl restart homeostat-agent; }
# Paquet dont l'agent est le script donné.
bad_deb() {
  rm -rf "$W/bad"; dpkg-deb -R "$AGENTS/homeostat-agent_$ARCH.deb" "$W/bad"
  printf '#!/bin/sh\n%s\n' "$1" > "$W/bad/usr/bin/homeostat-agent"
  dpkg-deb -b "$W/bad" "$W/agents/homeostat-agent_$ARCH.deb" >/dev/null
}
update_agent() { J="$(job '{"action":"agent"}')"; wait_for "$1" 480 "mise à jour de l'agent" finished "$J"; }
said() { api GET "/jobs/$J" | jq -r '"\(.error // "")\n\(.output)"' | tee >(sed 's/^/  | /' >&2) | grep -qF "$1" || fail "« $1 » absent du bilan"; ok "bilan : $1"; }
pid() { systemctl show -p MainPID --value homeostat-agent; }

step "Fichiers d'installation refermés une fois l'agent installé"
served() { # réponses des quatre adresses, sans certificat ni session
  local p; for p in install.sh install.ps1 api/v1/downloads "downloads/homeostat-agent_$ARCH.deb"; do
    curl -sk -o /dev/null -w '%{http_code} ' "$1/$p"; done
}
is "200 200 200 200 " "$(served https://localhost:7171)" "installation récente, port 7171"
python3 -c "import sqlite3,sys; c=sqlite3.connect(sys.argv[1],timeout=20); c.execute('UPDATE hosts SET enrolled_at = ?', ('2026-01-01T00:00:00Z',)); c.commit()" "$W/data/homeostat.db"
is "404 404 404 404 " "$(served https://localhost:7171)" "ensuite, port 7171"
is "404 404 404 404 " "$(served http://127.0.0.1:7272)" "ensuite, port 7272"
# Tout ce qui suit se fait fichiers fermés : seul le certificat de l'agent les ouvre.

step "Agent $OLD : mise à jour refusée avant tout changement"
make_old
wait_for "$OLD true true" 240 "version, peut se mettre à jour, ancien" host '"\(.agent_version) \(.self_update) \(.agent_old)"'
bad_deb 'echo homeostat-agent 0.0.1'
P="$(pid)"; update_agent failed
said "rien n'a été changé"
is "$P" "$(pid)" "service pas redémarré"

step "Nouvel agent qui ne joint pas le serveur : retour à l'ancien"
bad_deb "case \"\$*\" in --version) echo homeostat-agent $VERSION;; *run) exec sleep 600;; esac"
update_agent failed
said "l'agent $OLD a été remis en place"
is "homeostat-agent $OLD" "$(homeostat-agent --version)" "agent en place"
is active "$(systemctl is-active homeostat-agent)" "service"
SINCE="$(date +%s)"; wait_for oui 90 "contact de l'ancien agent" seen_since

step "Mise à jour depuis l'interface vers la $VERSION"
cp "$AGENTS/homeostat-agent_$ARCH.deb" "$W/agents/"
update_agent success
said "l'agent $VERSION est en service"
is "homeostat-agent $VERSION" "$(homeostat-agent --version)" "agent en place"
wait_for "$VERSION false" 120 "version vue par le serveur" host '"\(.agent_version) \(.agent_old)"'
wait_for non 30 "fichiers de travail" sh -c '[ -e /var/lib/homeostat-agent/update ] && echo oui || echo non'
[ -z "$(dpkg --audit)" ] && ok "paquets cohérents"

step "Binaire seul, sans paquet"
apt-get purge -y -q homeostat-agent >/dev/null
rm "$W/agents/homeostat-agent_$ARCH.deb"
install_agent
grep -q 404 <<<"$OUT" && [ ! -e /usr/bin/homeostat-agent ] || fail "l'ancienne commande aurait dû être refusée"
ok "ancienne commande refusée, rien n'est installé"
CMD="$(api POST "/hosts/$ID/token" | jq -r '.commands[0].debian')"
SINCE="$(date +%s)"; install_agent
is 0 $CODE "code de l'installation, après « Réenrôler »"
wait_for oui 60 "contact" seen_since
make_old
wait_for "$OLD true" 240 "agent ancien" host '"\(.agent_version) \(.self_update)"'
update_agent success
is "$(sha256sum < "$AGENTS/homeostat-agent-linux-$ARCH")" "$(sha256sum < /usr/bin/homeostat-agent)" "nouveau binaire en place"
systemctl disable --now homeostat-agent >/dev/null 2>&1
rm -f /etc/systemd/system/homeostat-agent.service /usr/bin/homeostat-agent
rm -rf /var/lib/homeostat-agent /var/log/homeostat-agent

printf '\nTout est bon.\n'
