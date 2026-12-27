#!/usr/bin/env bash
# =============================================================================
#  Construit tous les artefacts de release dans dist/ :
#    dist/homeostat-server_<ver>_amd64.deb          (inclut les agents à distribuer)
#    dist/homeostat-agent_<ver>_{amd64,arm64}.deb
#    dist/agents/                                   (contenu de /usr/share/homeostat/agents)
#  Prérequis : Debian 12 amd64, mingw-w64, gcc-aarch64-linux-gnu, libc6-dev-arm64-cross, cargo-deb
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)"
echo "==> Homeostat ${VERSION}"
rm -rf dist && mkdir -p dist/agents

bash packaging/build-agents.sh dist/agents dist
cp packaging/scripts/install-agent.ps1 dist/agents/

echo "==> serveur, et son paquet Debian (embarque dist/agents)"
cargo build --release --locked -p homeostat-server
cargo deb -p homeostat-server --no-build -o dist/

# Les fichiers publiés dans la Release, sous le nom où ils se téléchargent.
{
  (cd dist && sha256sum -- *.deb)
  (cd dist/agents && sha256sum -- homeostat-agent-linux-amd64 homeostat-agent-linux-arm64 homeostat-agent-windows-amd64.exe install-agent.ps1)
} > dist/SHA256SUMS
echo "==> artefacts :"
ls -lh dist dist/agents
