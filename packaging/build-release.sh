#!/usr/bin/env bash
# =============================================================================
#  Construit tous les artefacts de release dans dist/ :
#    dist/homeostat-server_<ver>_amd64.deb   (inclut les agents à distribuer)
#    dist/homeostat-agent_<ver>_amd64.deb
#    dist/agents/                              (contenu de /usr/share/homeostat/agents)
#  Prérequis : rustup target x86_64-pc-windows-gnu, mingw-w64, cargo-deb
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)"
echo "==> Homeostat ${VERSION}"
rm -rf dist && mkdir -p dist/agents

echo "==> compilation Linux (serveur + agent)"
cargo build --release --locked -p homeostat-server -p homeostat-agent

echo "==> compilation agent Windows (x86_64-pc-windows-gnu)"
cargo build --release --locked -p homeostat-agent --target x86_64-pc-windows-gnu

echo "==> paquet Debian de l'agent"
cargo deb -p homeostat-agent --no-build -o dist/

cp target/release/homeostat-agent dist/agents/homeostat-agent-linux-amd64
cp target/x86_64-pc-windows-gnu/release/homeostat-agent.exe dist/agents/homeostat-agent-windows-amd64.exe
cp dist/homeostat-agent_*_amd64.deb dist/agents/homeostat-agent_amd64.deb
cp packaging/scripts/install-agent.ps1 dist/agents/

echo "==> paquet Debian du serveur (embarque dist/agents)"
cargo deb -p homeostat-server --no-build -o dist/

# Les fichiers publiés dans la Release, sous le nom où ils se téléchargent.
{
  (cd dist && sha256sum -- *.deb)
  (cd dist/agents && sha256sum -- homeostat-agent-linux-amd64 homeostat-agent-windows-amd64.exe install-agent.ps1)
} > dist/SHA256SUMS
echo "==> artefacts :"
ls -lh dist dist/agents
