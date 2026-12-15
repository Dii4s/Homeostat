#!/usr/bin/env bash
# =============================================================================
#  Construit tous les artefacts de release dans dist/ :
#    dist/patchwarden-server_<ver>_amd64.deb   (inclut les agents à distribuer)
#    dist/patchwarden-agent_<ver>_amd64.deb
#    dist/agents/                              (contenu de /usr/share/patchwarden/agents)
#  Prérequis : rustup target x86_64-pc-windows-gnu, mingw-w64, cargo-deb
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)"
echo "==> Patchwarden ${VERSION}"
rm -rf dist && mkdir -p dist/agents

echo "==> compilation Linux (serveur + agent)"
cargo build --release --locked -p patchwarden-server -p patchwarden-agent

echo "==> compilation agent Windows (x86_64-pc-windows-gnu)"
cargo build --release --locked -p patchwarden-agent --target x86_64-pc-windows-gnu

echo "==> paquet Debian de l'agent"
cargo deb -p patchwarden-agent --no-build -o dist/

cp target/release/patchwarden-agent dist/agents/patchwarden-agent-linux-amd64
cp target/x86_64-pc-windows-gnu/release/patchwarden-agent.exe dist/agents/patchwarden-agent-windows-amd64.exe
cp dist/patchwarden-agent_*_amd64.deb dist/agents/patchwarden-agent_amd64.deb
cp packaging/scripts/install-agent.ps1 dist/agents/

echo "==> paquet Debian du serveur (embarque dist/agents)"
cargo deb -p patchwarden-server --no-build -o dist/

(cd dist && sha256sum ./*.deb agents/* > SHA256SUMS)
echo "==> artefacts :"
ls -lh dist dist/agents
