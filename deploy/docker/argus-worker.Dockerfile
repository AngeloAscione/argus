# syntax=docker/dockerfile:1.7
FROM rust:1.100.1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p argus-worker -p argus-cli

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system argus && useradd --system --gid argus --home /var/lib/argus --shell /usr/sbin/nologin argus \
    && install -d -o argus -g argus -m 0750 /var/lib/argus
COPY --from=builder /src/target/release/argus-worker /usr/local/bin/argus-worker
COPY --from=builder /src/target/release/argusctl /usr/local/bin/argusctl
USER argus
ENV ARGUS_CONFIG=/etc/argus/argus.toml
VOLUME ["/var/lib/argus", "/var/lib/argus/images"]
ENTRYPOINT ["/usr/local/bin/argus-worker"]
