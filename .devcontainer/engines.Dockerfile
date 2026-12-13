# Reasoning-engine image: the devcontainer plus every engine the
# examples under examples/engines/ and the Prowler comparison need.
#
# Build (amd64 so the Soufflé .deb installs; runs under emulation on
# Apple Silicon):
#   docker build --platform linux/amd64 -t stave-devcontainer:latest \
#     -f .devcontainer/Dockerfile .devcontainer
#   docker build --platform linux/amd64 -t stave-engines:latest \
#     -f .devcontainer/engines.Dockerfile .devcontainer
#
# Adds to the devcontainer (Z3 5.5.0, cvc5, swipl, Soufflé, Java):
#   yices-smt2  Yices 2.8.0 (SRI release, checksum-pinned)
#   clingo      Potassco clingo (Ubuntu "gringo" package)
#   python3     /opt/engines venv with python-sat (PySAT) and the clingo module
#   prowler     Prowler 5.29.2 in /opt/prowler (own venv: Prowler pins many deps)
#   go          Go 1.27.5 (checksum-pinned; matches stave/go.mod)
ARG BASE=stave-devcontainer:latest
FROM ${BASE}

ARG YICES_VERSION=2.8.0
ARG YICES_SHA256=10bf60dd8f96ac357aa168049697bed526a9bf5904906a8d79087ae150a4b2ef
# Matches ctf/prowler/capture/PROWLER_VERSION (the comparison harness pin).
ARG PROWLER_VERSION=5.29.2

RUN apt-get update \
    && apt-get install -y --no-install-recommends gringo unzip \
    && rm -rf /var/lib/apt/lists/*

RUN ARCH="$(dpkg --print-architecture)" \
    && if [ "$ARCH" != "amd64" ]; then echo "engines image is amd64-only (Soufflé, Yices release)"; exit 1; fi \
    && TGZ="yices-${YICES_VERSION}-x86_64-pc-linux-gnu-static-gmp.tar.gz" \
    && wget -q -O "/tmp/${TGZ}" "https://github.com/SRI-CSL/yices2/releases/download/yices-${YICES_VERSION}/${TGZ}" \
    && echo "${YICES_SHA256}  /tmp/${TGZ}" | sha256sum -c - \
    && mkdir -p /opt/yices \
    && tar -xzf "/tmp/${TGZ}" -C /opt/yices --strip-components=1 \
    && ln -s /opt/yices/bin/yices-smt2 /usr/local/bin/yices-smt2 \
    && ln -s /opt/yices/bin/yices /usr/local/bin/yices \
    && rm "/tmp/${TGZ}"

# Go — examples/external-forecast runs a Go helper against the core
# forecast package. Matches stave/go.mod; the repo vendors its modules,
# so `go run` needs no network inside the container.
ARG GO_VERSION=1.27.5
ARG GO_SHA256=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
RUN wget -q -O /tmp/go.tgz "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" \
    && echo "${GO_SHA256}  /tmp/go.tgz" | sha256sum -c - \
    && tar -xzf /tmp/go.tgz -C /usr/local \
    && rm /tmp/go.tgz
ENV PATH="/usr/local/go/bin:${PATH}" GOTOOLCHAIN=local GOFLAGS=-mod=vendor

RUN python3 -m venv /opt/engines \
    && /opt/engines/bin/pip install --no-cache-dir python-sat clingo \
    && python3 -m venv /opt/prowler \
    && /opt/prowler/bin/pip install --no-cache-dir "prowler==${PROWLER_VERSION}" \
    && ln -s /opt/prowler/bin/prowler /usr/local/bin/prowler

# Engine scripts call python3; make the PySAT venv the default python3.
ENV PATH="/opt/engines/bin:${PATH}"
# examples/clingo-constraints and sat-control-regression look for these.
ENV CLINGO_VENV=/opt/engines PYSAT_VENV=/opt/engines
# The repo is bind-mounted; never write __pycache__/*.pyc into it.
ENV PYTHONDONTWRITEBYTECODE=1

# Each tool must be on PATH: a pipe into head would hide a missing one.
RUN for t in z3 cvc5 yices-smt2 clingo swipl souffle prowler go; do command -v "$t" >/dev/null || { echo "missing: $t"; exit 1; }; done \
    && z3 --version | grep -q "Z3 version 5.5.0" \
    && z3 --version && cvc5 --version | head -1 && yices-smt2 --version | head -1 \
    && clingo --version | head -1 && swipl --version && souffle --version | head -1 \
    && python3 -c 'import pysat; print("pysat", pysat.__version__)' \
    && prowler --version && go version
