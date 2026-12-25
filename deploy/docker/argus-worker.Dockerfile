# syntax=docker/dockerfile:1.7
FROM rust:1.100.1-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends libclang-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY guest/linux/frida ./guest/linux/frida
RUN cargo build --release --locked -p argus-worker -p argus-cli

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 argus \
    && useradd --uid 10001 --gid 10001 --home-dir /var/lib/argus --shell /usr/sbin/nologin --no-create-home argus \
    && install -d -o 10001 -g 10001 -m 0750 /var/lib/argus /var/lib/argus/images \
    && install -d -m 0755 /etc/argus
COPY --from=builder /src/target/release/argus-worker /usr/local/bin/argus-worker
COPY --from=builder /src/target/release/argusctl /usr/local/bin/argusctl
COPY config/argus.toml.example /etc/argus/argus.toml
ENV ARGUS_CONFIG=/etc/argus/argus.toml
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/argus-worker"]
