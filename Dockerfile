# syntax=docker/dockerfile:1.7
# =============================================================================
#  Homeostat — image serveur
#  Contient le serveur + les agents (Debian .deb amd64 et Windows .exe) servis
#  aux machines lors de l'enrôlement.
# =============================================================================
# Même version que rust-toolchain.toml (vérifié par la CI).
FROM rust:1.100.1-bookworm AS build
# Celle de l'image suffit : pas de clippy ni rustfmt à télécharger.
ENV RUSTUP_TOOLCHAIN=1.100.1
RUN apt-get update && apt-get install -y --no-install-recommends mingw-w64 dpkg-dev && rm -rf /var/lib/apt/lists/* \
 && rustup target add x86_64-pc-windows-gnu \
 && cargo install cargo-deb --locked --version ^2
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release -p homeostat-server -p homeostat-agent \
 && cargo build --release -p homeostat-agent --target x86_64-pc-windows-gnu \
 && cargo deb -p homeostat-agent --no-build --no-strip -o /out/ \
 && mkdir -p /out/agents /out/bin \
 && cp target/release/homeostat-server /out/bin/ \
 && cp target/release/homeostat-agent /out/agents/homeostat-agent-linux-amd64 \
 && cp target/x86_64-pc-windows-gnu/release/homeostat-agent.exe /out/agents/homeostat-agent-windows-amd64.exe \
 && cp /out/homeostat-agent_*.deb /out/agents/homeostat-agent_amd64.deb

FROM debian:trixie-slim
LABEL org.opencontainers.image.title="homeostat" \
      org.opencontainers.image.description="Gestion centralisée des mises à jour Debian/Windows"
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tzdata && rm -rf /var/lib/apt/lists/* \
 && groupadd -r -g 7272 homeostat && useradd -r -u 7272 -g homeostat -d /data homeostat \
 && mkdir -p /data /etc/homeostat && chown homeostat:homeostat /data
COPY --from=build /out/bin/homeostat-server /usr/bin/homeostat-server
COPY --from=build /out/agents/ /usr/share/homeostat/agents/
COPY packaging/server.toml.example /usr/share/doc/homeostat/server.toml.example
ENV HOMEOSTAT_CONFIG=/etc/homeostat/server.toml \
    HOMEOSTAT_SERVER__DATA_DIR=/data \
    HOMEOSTAT_LOG__DIR=/data/logs \
    TZ=Europe/Paris
USER homeostat
VOLUME ["/data"]
EXPOSE 7272 7171
HEALTHCHECK --interval=30s --timeout=6s --start-period=20s --retries=3 CMD ["homeostat-server", "healthcheck"]
ENTRYPOINT ["homeostat-server"]
CMD ["run"]
