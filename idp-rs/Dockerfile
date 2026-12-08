# Rust IdP image: the compose default `idp` service.
FROM rust:1.100-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY keystone-idp ./keystone-idp
RUN cargo build --release --locked -p keystone-idp

# josekit links OpenSSL (libssl3) dynamically, which distroless/cc lacks.
# uid/gid 1000 matches the JS image's `node` user, so this image can take over
# an existing keystone-data volume (same jwks.json / cookie-keys.txt, 0600).
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends libssl3 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 1000 keystone \
 && useradd --uid 1000 --gid 1000 --home-dir /nonexistent --shell /usr/sbin/nologin keystone \
 && mkdir -p /data \
 && chown keystone:keystone /data
COPY --from=build /src/target/release/keystone-idp /usr/local/bin/keystone-idp
USER keystone
ENV PORT=3000 DATA_DIR=/data
EXPOSE 3000
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
  CMD ["/usr/local/bin/keystone-idp", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/keystone-idp"]
