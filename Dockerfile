# syntax=docker/dockerfile:1.7
# =============================================================================
#  Patchwarden — image serveur
#  Contient le serveur + les agents (Debian .deb amd64 et Windows .exe) servis
#  aux machines lors de l'enrôlement.
# =============================================================================
FROM rust:1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends mingw-w64 dpkg-dev && rm -rf /var/lib/apt/lists/* \
 && rustup target add x86_64-pc-windows-gnu \
 && cargo install cargo-deb --locked --version ^2
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release -p patchwarden-server -p patchwarden-agent \
 && cargo build --release -p patchwarden-agent --target x86_64-pc-windows-gnu \
 && cargo deb -p patchwarden-agent --no-build --no-strip -o /out/ \
 && mkdir -p /out/agents /out/bin \
 && cp target/release/patchwarden-server /out/bin/ \
 && cp target/release/patchwarden-agent /out/agents/patchwarden-agent-linux-amd64 \
 && cp target/x86_64-pc-windows-gnu/release/patchwarden-agent.exe /out/agents/patchwarden-agent-windows-amd64.exe \
 && cp /out/patchwarden-agent_*.deb /out/agents/patchwarden-agent_amd64.deb

FROM debian:trixie-slim
LABEL org.opencontainers.image.title="patchwarden" \
      org.opencontainers.image.description="Gestion centralisée des mises à jour Debian/Windows"
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tzdata && rm -rf /var/lib/apt/lists/* \
 && groupadd -r -g 7272 patchwarden && useradd -r -u 7272 -g patchwarden -d /data patchwarden \
 && mkdir -p /data /etc/patchwarden && chown patchwarden:patchwarden /data
COPY --from=build /out/bin/patchwarden-server /usr/bin/patchwarden-server
COPY --from=build /out/agents/ /usr/share/patchwarden/agents/
COPY packaging/server.toml.example /usr/share/doc/patchwarden/server.toml.example
ENV PATCHWARDEN_CONFIG=/etc/patchwarden/server.toml \
    PATCHWARDEN_SERVER__DATA_DIR=/data \
    PATCHWARDEN_LOG__DIR=/data/logs \
    TZ=Europe/Paris
USER patchwarden
VOLUME ["/data"]
EXPOSE 7272 7171
HEALTHCHECK --interval=30s --timeout=6s --start-period=20s --retries=3 CMD ["patchwarden-server", "healthcheck"]
ENTRYPOINT ["patchwarden-server"]
CMD ["run"]
