# Examples — Prerequisites

This file collects the host-side dependencies the engine
examples need. Stave itself has no native dependencies; these
prerequisites apply only to the example provers and engine
runners that consume Stave's exported facts.

## The `z3` command (for `smtprove/` examples)

The provers under `<example>/smtprove/` write SMT-LIB text and
start no solver: they need no cgo, no Z3 headers and no Go
binding. Pipe their output into the `z3` command, from the
`stave/` directory:

```bash
go run ./examples/<example>/smtprove | z3 -in
examples/lib/check-smtprove.sh     # every example against its expected/ output
```

The expected outputs are recorded with Z3 5.5.0. Distribution
packages can be older (Ubuntu 24.04 ships 4.8.12):

| OS | Command |
|---|---|
| macOS (Homebrew) | `brew install z3` |
| Linux | the `z3` binary from the [Z3 5.5.0 release](https://github.com/Z3Prover/z3/releases/tag/z3-5.5.0), or the devcontainer image (`.devcontainer/Dockerfile`) |

## SMT-LIB CLI solvers (for `z3-*` examples)

The SMT-LIB-only examples (`examples/z3-*`) shell out to the
solver CLIs — no Go binding, no CGO, no library import.

| OS | Command |
|---|---|
| Ubuntu 22.04 / 24.04 | `sudo apt-get install -y z3 cvc5` |
| Debian 12+ | `sudo apt-get install -y z3 cvc5` |
| Fedora / RHEL | `sudo dnf install -y z3 cvc5` |
| macOS (Homebrew) | `brew install z3 cvc5` |

Yices (optional cross-check) is at https://yices.csl.sri.com/.

## Soufflé (for `souffle-reachability/`)

Soufflé doesn't ship a Python wheel, so it's a system binary.

| OS | Command |
|---|---|
| Ubuntu 22.04 / 24.04 with sudo | `sudo apt-get install -y souffle` |
| Ubuntu 24.04 without sudo | extract the upstream `.deb` into `~/.local`: `curl -fsSL https://github.com/souffle-lang/souffle/releases/download/2.5/x86_64-ubuntu-2404-souffle-2.5-Linux.deb -o /tmp/s.deb && dpkg-deb -x /tmp/s.deb /tmp/sx && cp /tmp/sx/usr/bin/souffle* ~/.local/bin/ && export PATH=$HOME/.local/bin:$PATH` |
| macOS (Homebrew) | `brew install souffle` |

## SWI-Prolog (for `prolog-proof-trees/`)

| OS | Command |
|---|---|
| Ubuntu 22.04 / 24.04 | `sudo apt-get install -y swi-prolog` |
| Fedora / RHEL | `sudo dnf install -y pl` |
| macOS (Homebrew) | `brew install swi-prolog` |

## Python venv (for `clingo-constraints/`, `sat-control-regression/`)

These engines ship as Python libraries (no system binary).

```bash
python3 -m venv .tools-venv
.tools-venv/bin/pip install clingo python-sat pyyaml
```

The compare-engines harness expects the venv at
`<repo-root>/.tools-venv` by default. Override with
`CLINGO_VENV` / `PYSAT_VENV` env vars.

## Java (optional, for TLA+/TLC)

The TLA+ engine example (`examples/tlaplus-temporal-safety/`)
ships with a Python BFS that runs without Java. The
`CognitoSafety.tla` + `CognitoSafety.cfg` files are for
TLC users:

```bash
curl -fsSL -o tla2tools.jar \
  https://github.com/tlaplus/tlaplus/releases/latest/download/tla2tools.jar
java -cp tla2tools.jar tlc2.TLC CognitoSafety.tla -config CognitoSafety.cfg
```

Java 17+ recommended. The Python runner is the foundational
path for the example; TLC is the upgrade route when temporal
properties become required.

## Why the prereqs aren't bundled

Stave is air-gapped by design: it ships as a single Go binary
with no runtime dependencies. The example provers and engine
runners are *demonstrations* of what external tools can do
with Stave's fact export — each one is opt-in, and each
needs its own runtime installed by the operator. The
boundary between Stave and the engines is the on-disk file
format (JSONL or SMT-LIB v2); no engine is invoked as a
subprocess by Stave itself.
