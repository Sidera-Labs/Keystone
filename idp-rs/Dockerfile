# Rust IdP image. Opt-in under the compose `rust` profile; JS idp/ stays the
# default until the flip (#24 phase 2).
FROM rust:1.98-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY keystone-idp ./keystone-idp
RUN cargo build --release --locked -p keystone-idp

# josekit links OpenSSL (libssl3) dynamically, which distroless/cc lacks.
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends libssl3 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin keystone \
 && mkdir -p /data \
 && chown keystone:keystone /data
COPY --from=build /src/target/release/keystone-idp /usr/local/bin/keystone-idp
USER keystone
ENV PORT=3000 DATA_DIR=/data
EXPOSE 3000
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
  CMD ["/usr/local/bin/keystone-idp", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/keystone-idp"]
