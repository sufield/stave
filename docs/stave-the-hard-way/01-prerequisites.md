# Lab 01 — Prerequisites

## Install Stave

Download the latest release from the [Stave releases page](https://github.com/sufield/stave/releases)
or build from source:

```bash
git clone https://github.com/sufield/stave.git
cd stave
make build
```

## Verify Your Environment

```bash
stave --version
```

Expected output:

```
stave version edge (production)
```

Check the other tools the labs use:

```bash
git --version
jq --version
```

Each prints a version. You need: `stave`, `git`, `jq`. AWS CLI is optional — all exercises use
pre-built fixtures. No AWS credentials required.

## Clone the Repository

If you built from source, you already have it. Otherwise:

```bash
git clone https://github.com/sufield/stave.git
cd stave
```

The fixtures live under `internal/fixtures/labs/`. You will reference them
throughout the tutorial.

## Verify

Run these commands. All succeed:

```bash
stave --version
git --version
jq --version
```

Next: [Lab 02 — Observations](02-observations.md)

https://youtu.be/Idc3IVTTrg4
