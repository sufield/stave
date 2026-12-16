# Build stage: compile stave and the z3 example (both cgo-free:
# the example writes SMT-LIB text and starts no solver) from source.
FROM golang:1.27.5-bookworm AS builder
ARG VERSION=edge
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN make sync-schemas sync-controls && \
    CGO_ENABLED=0 go build -ldflags "-s -w -X github.com/sufield/stave/internal/version.String=${VERSION}" -o /stave ./cmd/stave && \
    CGO_ENABLED=0 go build -ldflags "-s -w" -o /z3-example ./examples/z3-public-exposure

# Z3 5.5.0, the version Stave's SMT-LIB output is tested with, from the
# official z3-solver wheel (same source and checksums as
# .devcontainer/Dockerfile). The wheel carries the z3 binary and libz3.
FROM golang:1.27.5-bookworm AS z3
ARG Z3_VERSION=5.5.0
ARG Z3_SHA256_AMD64=fd14a8733748c4e5a6f8aa458ab592753436c97ee0900a17bcfd6f618bc7d060
ARG Z3_SHA256_ARM64=c5b8e9128dc835a341ab603541e8439af2c8643ee90900f77dc37e8edd6442f4
RUN apt-get update && \
    apt-get install -y --no-install-recommends unzip && \
    rm -rf /var/lib/apt/lists/* && \
    ARCH="$(dpkg --print-architecture)" && \
    case "$ARCH" in \
      amd64) WHL="z3_solver-${Z3_VERSION}.0-py3-none-manylinux_2_27_x86_64.whl"; SUM="$Z3_SHA256_AMD64" ;; \
      arm64) WHL="z3_solver-${Z3_VERSION}.0-py3-none-manylinux_2_38_aarch64.whl"; SUM="$Z3_SHA256_ARM64" ;; \
      *) echo "no Z3 wheel for $ARCH"; exit 1 ;; \
    esac && \
    wget -q -O "/tmp/$WHL" "https://github.com/Z3Prover/z3/releases/download/z3-${Z3_VERSION}/$WHL" && \
    echo "$SUM  /tmp/$WHL" | sha256sum -c - && \
    mkdir -p /tmp/z3 /out/lib && unzip -q "/tmp/$WHL" -d /tmp/z3 && \
    install -m 755 "/tmp/z3/z3_solver-${Z3_VERSION}.0.data/data/bin/z3" /out/z3 && \
    cp -a /tmp/z3/z3/lib/libz3.so* /out/lib/

# Runtime stage: stave, the z3 example and the z3 solver. Debian
# trixie, because the arm64 Z3 wheel needs glibc 2.38 (bookworm has
# 2.36).
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN groupadd -g 10001 stave && \
    useradd -u 10001 -g stave -m -d /work stave && \
    apt-get update && \
    apt-get install -y --no-install-recommends jq && \
    rm -rf /var/lib/apt/lists/*
COPY --from=z3 /out/z3 /usr/local/bin/z3
COPY --from=z3 /out/lib/ /usr/local/lib/
RUN ldconfig && z3 --version | grep -q "Z3 version 5.5.0"
COPY --from=builder /stave /usr/local/bin/stave
COPY --from=builder /z3-example /usr/local/bin/z3-example
COPY build/docker/demo/scenarios/ /scenarios/
COPY build/docker/demo/all_controls.txt /scenarios/all_controls.txt
COPY build/docker/demo/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
USER stave
WORKDIR /work
ENTRYPOINT ["/entrypoint.sh"]
CMD ["--scenario", "1"]
