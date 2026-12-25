# syntax=docker/dockerfile:1.7
FROM rust:1.100.1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p argus-api

FROM debian:bookworm-slim
RUN groupadd --system argus && useradd --system --gid argus --home /var/lib/argus --shell /usr/sbin/nologin argus \
    && install -d -o argus -g argus -m 0750 /var/lib/argus /usr/share/argus/web
COPY --from=builder /src/target/release/argus-api /usr/local/bin/argus-api
# Build web/dist with scripts/build-web.sh before docker build, then place it in ./web/dist.
COPY web/dist/ /usr/share/argus/web/
USER argus
ENV ARGUS_WEB_DIR=/usr/share/argus/web ARGUS_CONFIG=/etc/argus/argus.toml
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/argus-api"]
