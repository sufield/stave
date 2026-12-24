# Generate Evidence Packets

Produce tamper-evident bundles for auditors. An evidence packet
includes the evaluation output, the observations used, and a
cryptographic signature tying them together.

## Create a bundle

```bash
# doctest:skip — creates output directory and files
# Run evaluation and bundle the results
stave-grc bundle audit \
  --framework hipaa \
  --period Q2-2026 \
  --out evidence-2026-Q2
```

## Sign and verify

```bash
# doctest:skip — creates key files and requires snapshot
# One-time key setup
stave-grc attest keygen --out stave-attest

# Sign a snapshot
stave-grc attest sign --snapshot ./snapshot.json --key stave-attest.pem

# Verify a snapshot wasn't altered
stave-grc attest verify --snapshot ./snapshot.json --key stave-attest.pub
```

## Sanitize before sharing

```bash
# doctest:skip — needs an observations directory
# Remove infrastructure identifiers from the findings
stave apply --observations ./observations --sanitize --format json > sanitized.json
```

To share a snapshot itself, call `stave.SanitizeSnapshot` from Go: it
replaces ARNs and account IDs with keyed tokens, and the result can still be
evaluated.

See also: `stave-grc bundle --help` for all bundling options.
