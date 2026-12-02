# syntax=docker/dockerfile:1.7
FROM rust:1.91-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p mesh-daemon

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 ca-certificates && rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 10001 --system dmoe && \
    useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin dmoe && \
    mkdir -p /run/dmoe /var/lib/dmoe-mesh && chown 10001:10001 /run/dmoe /var/lib/dmoe-mesh
COPY --from=builder --chown=root:root /src/target/release/mesh-daemon /usr/local/bin/dmoe-mesh-daemon
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/dmoe-mesh-daemon"]
