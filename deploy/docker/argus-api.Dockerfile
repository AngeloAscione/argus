# syntax=docker/dockerfile:1.7
FROM rust:1.100.1-bookworm AS web-builder
WORKDIR /src/web
COPY web/Cargo.toml web/Cargo.lock ./
COPY web/src ./src
COPY web/dist/index.html web/dist/app.js ./dist/
RUN set -eu; \
    WBGEN="$(awk '/^name = "wasm-bindgen"$/{found=1} found && /^version = /{gsub(/"/,"",$3); print $3; exit}' Cargo.lock)"; \
    cargo install wasm-bindgen-cli --version "$WBGEN" --locked
RUN set -eu; \
    rustup target add wasm32-unknown-unknown; \
    cargo build --release --locked --target wasm32-unknown-unknown; \
    wasm-bindgen --target web --out-dir dist/pkg target/wasm32-unknown-unknown/release/argus_web.wasm

FROM rust:1.100.1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p argus-api -p argus-cli

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 argus \
    && useradd --uid 10001 --gid 10001 --home-dir /var/lib/argus --shell /usr/sbin/nologin --no-create-home argus \
    && install -d -o 10001 -g 10001 -m 0750 /var/lib/argus /usr/share/argus/web \
    && install -d -m 0755 /etc/argus
COPY --from=builder /src/target/release/argus-api /usr/local/bin/argus-api
COPY --from=builder /src/target/release/argusctl /usr/local/bin/argusctl
COPY --from=web-builder /src/web/dist/ /usr/share/argus/web/
COPY config/argus.toml.example /etc/argus/argus.toml
USER 10001:10001
ENV ARGUS_WEB_DIR=/usr/share/argus/web ARGUS_CONFIG=/etc/argus/argus.toml
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=6 \
    CMD ["curl", "-fsS", "http://127.0.0.1:8080/healthz"]
ENTRYPOINT ["/usr/local/bin/argus-api"]
