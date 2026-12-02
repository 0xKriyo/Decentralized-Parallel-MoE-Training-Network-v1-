# syntax=docker/dockerfile:1.7
FROM golang:1.26-bookworm AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/dmoe-coordinator ./cmd/coordinator && \
    CGO_ENABLED=0 go build -o /out/dmoe-pki-init ./cmd/pki-init

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 10002 --system dmoe-coord && \
    useradd --uid 10002 --gid 10002 --system --no-create-home --shell /usr/sbin/nologin dmoe-coord && \
    mkdir -p /var/lib/dmoe-coord && chown 10002:10002 /var/lib/dmoe-coord
COPY --from=builder --chown=root:root /out/dmoe-coordinator /usr/local/bin/dmoe-coordinator
COPY --from=builder --chown=root:root /out/dmoe-pki-init /usr/local/bin/dmoe-pki-init
USER 10002:10002
ENTRYPOINT ["/usr/local/bin/dmoe-coordinator"]
