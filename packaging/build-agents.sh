#!/usr/bin/env bash
# =============================================================================
#  Construit les agents de toutes les architectures, tels que le serveur les distribue :
#    build-agents.sh <dossier des agents> <dossier des .deb versionnés>
#  Utilisé par build-release.sh et par le Dockerfile, sur une machine amd64 en Debian 12.
# =============================================================================
set -euo pipefail
AGENTS="$1" DEBS="$2"
cd "$(dirname "$0")/.."
mkdir -p "$AGENTS" "$DEBS"

# Compilé avec une glibc plus récente, l'agent ne démarre pas sur Debian 12.
GLIBC=2.36
max_glibc() { readelf -V "$1" | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/GLIBC_//' | sort -Vu | tail -n1; }

for t in x86_64-unknown-linux-gnu:amd64 aarch64-unknown-linux-gnu:arm64; do
  target="${t%:*}" arch="${t#*:}"
  echo "==> agent Linux $arch"
  cargo build --release --locked -p homeostat-agent --target "$target"
  bin="target/$target/release/homeostat-agent"
  need="$(max_glibc "$bin")"
  if [ "$(printf '%s\n' "$need" "$GLIBC" | sort -V | tail -n1)" != "$GLIBC" ]; then
    echo "agent $arch : demande glibc $need, donc plus récent que Debian 12 ($GLIBC). Compiler dans l'image du Dockerfile." >&2
    exit 1
  fi
  cargo deb -p homeostat-agent --no-build --no-strip --target "$target" -o "$DEBS/"
  cp "$bin" "$AGENTS/homeostat-agent-linux-$arch"
  cp "$DEBS"/homeostat-agent_*_"$arch".deb "$AGENTS/homeostat-agent_$arch.deb"
done

echo "==> agent Windows amd64"
cargo build --release --locked -p homeostat-agent --target x86_64-pc-windows-gnu
cp target/x86_64-pc-windows-gnu/release/homeostat-agent.exe "$AGENTS/homeostat-agent-windows-amd64.exe"
