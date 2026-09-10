# Optional stub — not wired into docker-compose (JS idp/ stays default).
FROM rust:1.85-bookworm AS build
WORKDIR /src
COPY Cargo.toml ./
COPY keystone-idp ./keystone-idp
RUN cargo build --release -p keystone-idp

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/keystone-idp /usr/local/bin/keystone-idp
USER nonroot
ENV PORT=3000
EXPOSE 3000
ENTRYPOINT ["/usr/local/bin/keystone-idp"]
