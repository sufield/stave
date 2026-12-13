FROM mcr.microsoft.com/devcontainers/base:ubuntu-24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl wget gnupg2 \
        build-essential pkg-config jq make \
        python3 python3-venv python3-dev python3-pip \
        swi-prolog cvc5 unzip \
        default-jre-headless \
    && rm -rf /var/lib/apt/lists/*

# Z3 5.5.0, the version Stave's SMT-LIB output is tested with (Ubuntu's
# package is 4.8.12). Installed from the official z3-solver wheel: it carries
# the z3 binary, libz3 and the headers, and needs glibc 2.27 (amd64) or 2.38
# (arm64); the release's plain Linux zips need glibc 2.43 on amd64.
ARG Z3_VERSION=5.5.0
ARG Z3_SHA256_AMD64=fd14a8733748c4e5a6f8aa458ab592753436c97ee0900a17bcfd6f618bc7d060
ARG Z3_SHA256_ARM64=c5b8e9128dc835a341ab603541e8439af2c8643ee90900f77dc37e8edd6442f4
RUN ARCH="$(dpkg --print-architecture)" \
    && case "$ARCH" in \
         amd64) WHL="z3_solver-${Z3_VERSION}.0-py3-none-manylinux_2_27_x86_64.whl"; SUM="$Z3_SHA256_AMD64" ;; \
         arm64) WHL="z3_solver-${Z3_VERSION}.0-py3-none-manylinux_2_38_aarch64.whl"; SUM="$Z3_SHA256_ARM64" ;; \
         *) echo "no Z3 wheel for $ARCH"; exit 1 ;; \
       esac \
    && wget -q -O "/tmp/$WHL" "https://github.com/Z3Prover/z3/releases/download/z3-${Z3_VERSION}/$WHL" \
    && echo "$SUM  /tmp/$WHL" | sha256sum -c - \
    && mkdir /tmp/z3 && unzip -q "/tmp/$WHL" -d /tmp/z3 \
    && install -m 755 "/tmp/z3/z3_solver-${Z3_VERSION}.0.data/data/bin/z3" /usr/local/bin/z3 \
    && cp -a /tmp/z3/z3/lib/libz3.so* /usr/local/lib/ \
    && cp -a /tmp/z3/z3/include/. /usr/local/include/ \
    && ldconfig && rm -rf /tmp/z3 "/tmp/$WHL" \
    && z3 --version | grep -q "Z3 version ${Z3_VERSION}"

# Souffle 2.5 was packaged against libffi7; Ubuntu 24.04 ships libffi8.
# Pull libffi7 from focal to satisfy the dependency.
RUN ARCH="$(dpkg --print-architecture)" \
    && case "$ARCH" in \
         amd64) MIRROR="http://archive.ubuntu.com/ubuntu" ;; \
         arm64|*) MIRROR="http://ports.ubuntu.com/ubuntu-ports" ;; \
       esac \
    && wget -q -O /tmp/libffi7.deb "${MIRROR}/pool/main/libf/libffi/libffi7_3.3-4_${ARCH}.deb" \
    && apt-get update \
    && apt-get install -y --no-install-recommends /tmp/libffi7.deb \
    && rm /tmp/libffi7.deb \
    && rm -rf /var/lib/apt/lists/*

# Souffle 2.5 — Datalog reasoning engine (amd64 only; release artifact is x86_64).
RUN ARCH="$(dpkg --print-architecture)" \
    && if [ "$ARCH" = "amd64" ]; then \
         wget -q -O /tmp/souffle.deb https://github.com/souffle-lang/souffle/releases/download/2.5/x86_64-ubuntu-2404-souffle-2.5-Linux.deb \
         && apt-get update \
         && apt-get install -y --no-install-recommends /tmp/souffle.deb \
         && rm /tmp/souffle.deb \
         && rm -rf /var/lib/apt/lists/*; \
       else \
         echo "Skipping Souffle .deb install on $ARCH (no upstream package); the souffle-reachability example will be unavailable." ; \
       fi
