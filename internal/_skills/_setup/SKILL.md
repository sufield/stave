---
name: stave-setup
description: Build Stave from source and verify the binary and control catalog work, adapting to what is already installed
triggers:
  - first time touching Stave
  - install Stave
  - build Stave
  - set up Stave
  - get started with Stave
requires:
  - go (the version in go.mod or later — see https://go.dev/dl/)
  - git
  - jq (apt: sudo apt install jq)
---

# stave-setup

## What this skill does
Installs prerequisites, builds Stave from source, and verifies the binary +
control catalog. Adapts to what is already installed — skip steps whose check
already passes.

**Time:** ~5 minutes. **No AWS account needed.**

## Steps

### 1. Check Go (the version in `go.mod` or later)
```
go version
```
- Go at or above the `go` directive in `go.mod` → proceed.
- Missing or older → install the version `go.mod` names (run from the repo root):
  ```
  GO_VERSION=$(awk '/^go /{print $2}' go.mod)
  wget "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz"
  sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf "go${GO_VERSION}.linux-amd64.tar.gz"
  export PATH=$PATH:/usr/local/go/bin
  go version   # → go${GO_VERSION}
  ```

### 2. Check jq
```
jq --version || sudo apt install -y jq
```

### 3. Clone and build
```
git clone https://github.com/sufield/stave
cd stave
make build
```
`make build` sets the version flags; a bare `go build ./cmd/stave` also works
(embedded data needs no sync step). If the build fails, report the output
verbatim (usually a Go-version mismatch).

### 4. Verify the binary
```
./stave version
```
Expect a version line (e.g. `edge (production)`). Both `./stave version` and
`./stave --version` work.

### 5. Verify the control catalog
```
find internal/controls -name 'CTL.*.yaml' | wc -l
```
Expect **3,300+** files. If 0, the `internal/controls/` directory didn't clone — re-check step 3.

### 6. Read one control
```
./stave diagnose control CTL.IAM.ESCALATE.CREATEACCESSKEY.001
```
Expect the control's name, description and the fields it reads.

## Success
A working `stave` binary with 3,300+ controls that explains a control.
**Next:** `first-evaluation`.
