# syntax=docker/dockerfile:1.7
FROM rust:1.91-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p mesh-daemon

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/mesh-daemon /usr/local/bin/dmoe-mesh-daemon
ENTRYPOINT ["/usr/local/bin/dmoe-mesh-daemon"]
