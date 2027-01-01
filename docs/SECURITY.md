# Security Policy

This policy covers the **Stave CLI**.

## Reporting a Vulnerability

Please report security vulnerabilities through [GitHub Security Advisories](https://github.com/sufield/stave/security/advisories/new).

**Do not** open a public issue for security vulnerabilities.

### What to include

- Description of the vulnerability
- Steps to reproduce
- Affected versions (or "all" if unknown)
- Impact assessment

### What to expect

- **Acknowledgment** within 3 business days
- **Initial assessment** within 7 business days
- **Fix or remediation** timeline communicated after assessment

## Supported Versions

| Version | Supported |
|---------|-----------|
| Latest release | Yes |
| Previous minor | Best effort |
| Older | No |

## Security Design

Stave is designed with a minimal attack surface:

- **No network access in the binary** — Stave makes zero network connections and does not import `net/http`, `crypto/tls`, or network dialing packages in any runtime or CLI command. This is enforced by test suites. All commands operate entirely on local files.
- **Subprocess execution** — The CLI uses `os/exec` in two places: `stave-grc bundle` (self re-exec for sealed evaluation) and terminal pager display. The evaluation engine does not spawn subprocesses.
- **No stored state unless you ask** — Stave saves no report by default. With `STAVE_ASSESSMENT_CACHE=1` and `--eval-time`, `stave apply` and `stave ci gate --policy fail_on_overdue_upcoming` save each full report in a cache: `~/Library/Caches/stave/assessments/v1` on macOS, `$XDG_CACHE_HOME/stave/assessments/v1` or `~/.cache/stave/assessments/v1` on Linux, `%LocalAppData%\stave\assessments\v1` on Windows. The reports contain ARNs, also with `--sanitize`. Files are readable only by you, and above 500 MB Stave deletes the oldest ones; to clear the cache, delete the folder. Up to v0.0.4 the cache was on by default, so an old folder may still exist. The Go library (`pkg/stave`) has no cache unless `Config.CacheDir` is set. No databases or config files are created.
- **Read-only inputs** — Observation and control files are never modified.
- **Air-gapped operation** — Stave is 100% air-gapped and architecturally incapable of networking. Stave is safe to run in air-gapped, network-isolated, and offline-only environments. Build and release processes (CI, signing, SBOM generation) require network access; see [Offline & Air-Gapped Operation](https://www.systeminvariant.dev/docs/explanation/offline-airgapped) for the full inventory.
- **Air-gapped by default** — Every command is air-gapped with no flag required. Proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) are ignored.
- **Runtime offline confirmation** — All JSON output includes `"offline": true` in the `run` metadata, and `stave version --capabilities` includes `"offline": true` at the top level. These confirm the evaluation engine's architectural guarantee.

### Transitive `net` package usage

The `pflag` library (used by Cobra for flag parsing) transitively imports the `net` package for `net.ParseIP()` and related IP address parsing functions. This is **parsing-only** — no sockets are opened, no connections are made, and no network I/O occurs. Neither the CLI layer nor the evaluation engine imports `net/http`, `net/rpc`, `crypto/tls`, or any package that performs network I/O.

### Development tools that use os/exec

Stave repository code does not include a recording generator. Terminal recording automation is owned by the sibling `publisher` workspace (`../publisher/generate-recordings.sh`) and is outside the Stave runtime/release artifact scope.

### Filesystem Safety

Stave enforces strict filesystem safety properties:

- **No file deletion during normal operation** — Stave does not delete user files during normal operation.
- **All writes are user-controlled** — Output files are only created when explicitly requested via `--out` flags. The report cache described above is off unless you turn it on.
- **No-overwrite by default** — `stave ci baseline save` refuses to overwrite a file unless `--force` is passed, and then writes only the file that `--out` names. `stave exempt` changes the acceptance file that you name: it holds `<file>.lock` for the time of the change, so parallel commands lose no entry, and replaces the file in one step. This prevents silent data loss.
- **No-symlink-write by default** — All write commands refuse to write through symbolic links unless `--allow-symlink-output` is passed; `--force` alone is not enough. This prevents symlink-based write attacks where an attacker places a symlink at the output path pointing to a sensitive file.
- **Path traversal protection** — The control registry index (`_registry/controls.index.json`) validates all relative paths to prevent directory traversal (e.g., `../../../etc/passwd`). Paths are cleaned and verified to remain within the control root.
- **Bucket name validation** — Bucket names from AWS snapshot data are validated against S3 naming rules before being used in file paths, preventing path injection via crafted bucket names.
- **Path normalization** — All user-supplied paths from CLI flags are cleaned (`filepath.Clean`) to normalize `.`/`..` segments and duplicate separators.
- **Restricted output permissions** — Output directories are created with `0700` (owner-only) and files with `0600` (owner read/write only). Log files use `0644` for aggregation compatibility.

**Shared-system guidance:** On multi-user systems, verify your umask is restrictive (`umask 077`) and write outputs into a private directory (e.g., `~/stave-output/`) to prevent other users from reading evaluation results.

See [Data Flow and I/O](https://www.systeminvariant.dev/docs/explanation/data-flow) for the per-command I/O model.

For a detailed security assessment, see [Security and Trust](https://www.systeminvariant.dev/docs/explanation/trust-and-security), [Execution Safety](https://www.systeminvariant.dev/docs/explanation/execution-safety), and [Data Flow and I/O](https://www.systeminvariant.dev/docs/explanation/data-flow).

## How to Verify No Network at Runtime

You can independently verify that Stave makes zero network syscalls:

**Linux (strace):**

```bash
# doctest:skip — requires strace and user-supplied paths
strace -f -e trace=network ./stave apply \
  --controls ./controls --observations ./obs 2>&1 | grep -E 'socket|connect|sendto|recvfrom|getaddrinfo'
# Expected: no output (zero network syscalls)
```

**macOS (dtruss):**

```bash
# doctest:skip — requires dtruss/root and user-supplied paths
sudo dtruss -f ./stave apply \
  --controls ./controls --observations ./obs 2>&1 | grep -iE 'socket|connect'
# Note: macOS dtruss output is noisier; filter for socket/connect only
```

**Container-based (works on any OS):**

```bash
# doctest:skip — requires docker and user-supplied paths
docker run --rm --network=none -v "$(pwd):/work" -w /work "golang:$(awk '/^go /{print $2}' go.mod)" \
  ./stave apply --controls ./controls --observations ./obs
# If this succeeds, the binary works with zero network access
```

## Network Policy

**Runtime:** Stave requires zero outbound network connections. Corporate firewalls, egress policies, and NSGs can deny all outbound traffic and Stave will operate normally. No proxy configuration, DNS resolution, or TLS certificates are needed.

**Build/CI/Release:** Building from source and release signing require network access for Go module downloads, CI runners, Sigstore signing, and artifact uploads. See [Offline & Air-Gapped Operation](https://www.systeminvariant.dev/docs/explanation/offline-airgapped) and [Release Security](trust/02-release-security.md) for the full inventory.

## Privileges

Stave requires no elevated privileges at any stage:

- **Build:** `make build` runs as the current user. No root or sudo required.
- **Install:** `make install` writes to `$GOPATH/bin/`. No system directories are modified.
- **Run:** Stave reads user-owned files and writes to user-owned paths or stdout. It makes no privileged syscalls, requires no `CAP_*` capabilities, and has no setuid/setgid bits.
- **Docker:** The demo image runs as a non-root user (UID 10001). See `docs-content/demo/Dockerfile`.
- **Output permissions:** All output directories use `0700` and files use `0600` (owner-only access).

## Credential-less Operation

Stave never requires, reads, or processes cloud credentials:

- **Source type validation is local** — The `generated_by.source_type` field is validated against a built-in allowlist. Accepted source types do not imply cloud API access; all inputs are local snapshot files. Run `stave version --capabilities` to see the current allowlist.
- **No credential environment variables** — Stave does not read `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_PROFILE`, `GOOGLE_APPLICATION_CREDENTIALS`, or any other credential-related environment variable. The variables it does read, such as `NO_COLOR` (per [no-color.org](https://no-color.org/)) and `STAVE_ASSESSMENT_CACHE`, hold no credentials.
- **No credential files** — Stave does not read `~/.aws/credentials`, `~/.aws/config`, service account key files, or any credential store.
- **No cloud API calls** — Stave never contacts AWS or any other cloud API. All input is local files.
- **Snapshot export is external** — Users export configuration snapshots using their own tools (AWS CLI, Terraform) outside of Stave. Stave reads the resulting local files only.

The `internal/platform/logging/sanitize.go` file contains a list of sensitive key patterns (`token`, `secret`, `password`, etc.) used to sanitize values from log output. This is **defensive log hygiene** — it prevents accidental logging of secrets that users might pass as CLI arguments. Stave does not consume or process these values.

See [https://www.systeminvariant.dev/docs/how-to/s3-assessment](https://www.systeminvariant.dev/docs/how-to/s3-assessment) for the recommended workflow showing the credential boundary between user tools and Stave.

### Snapshot sensitivity

Terraform plan/state exports and AWS CLI snapshots may contain embedded credentials or sensitive values in rare cases. Stave treats all resource properties as opaque data and does not detect or filter secrets within snapshots.

**Recommendations:**
- Do not include raw secrets in Terraform state/plan exports passed to Stave.
- Use `--sanitize` when sharing evaluation output to replace asset names, ARNs and account IDs with tokens.
- Treat all snapshot files as sensitive data and apply your organization's data handling policies.

See [Sharing Outputs Safely](https://www.systeminvariant.dev/docs/how-to/sanitization) for details on sanitization and scrubbing.

## Synthetic Test Data

All AWS account IDs (e.g., `123456789012`, `777666555444`), ARNs, and bucket names appearing in `testdata/`, `case-studies/`, and documentation are **synthetic placeholders**. They do not correspond to real AWS accounts or infrastructure. AWS example credentials (`AKIAIOSFODNN7EXAMPLE`) are [official AWS documentation placeholders](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html).

## Sharing Outputs Safely

When sharing Stave outputs for review, use `--sanitize` to replace asset names, ARNs and account IDs with tokens. See [Sharing Outputs Safely](https://www.systeminvariant.dev/docs/how-to/sanitization) for details.

## Output Sanitization Reference

### `--sanitize`

Replaces asset names, ARNs and account IDs with tokens like
`SANITIZED_5d0bcaaafa4710f6`, in every output format. `stave apply`, `lint`,
`diff`, `plan`, `diagnose` and its subcommands, `ci gate` and `ci baseline
check` accept it. Other commands refuse the flag, so they can't ignore it
silently: `ci baseline save` and `exempt` work with files that need the real
names.

`STAVE_SANITIZE=1` does the same for every command that you run. `ci baseline
save` and `exempt` refuse it too; pass `--sanitize=false` to run them. Yes and
no can be written as `1`/`0`, `true`/`false`, `yes`/`no` or `on`/`off`. Any
other value stops the run (exit 2). An empty value counts as not set.

**The tokens use a secret key.** Stave makes a new random key for each run and
never stores it.

- Within one output, the same name always gets the same token, so you can still
  see that two findings are about the same asset.
- In the next run, every token is different. You can't match tokens between two
  outputs.
- Nobody can check a guessed name against a token, because that needs the key.

**What is masked**

| What | Where |
|------|-------|
| Asset IDs | Everywhere: findings, chains, near misses, exempted and unevaluated assets, diffs, lint results, the `--trace` file |
| ARNs, in every AWS partition (`aws`, `aws-us-gov`, `aws-cn` and others) | As above, and inside error messages and logs. An S3 asset ID keeps its start: `arn:aws:s3:::SANITIZED_...` |
| Account IDs | As above, also when the snapshot holds them as numbers |
| Observed text values | Evidence, fix text and diffs. True, false and other numbers stay |
| Map keys | A key that is the ID or name of an asset in the snapshot, or that doesn't look like a field name |
| Policy statement IDs and ACL grantees | Evidence |
| Reasons in your acceptance file | The reason and rationale of an acknowledgment or exception, and the pattern and reason of an exemption |
| IDs that are a hash of an asset ID | `finding_id`, `issue_id`, `fix_plan.id`, `contributing_fact_ids` |
| Folders in paths | Only the last part stays, unless you use `--path-mode full` |
| What you typed | An error never repeats a word from your command line that isn't a command, a flag or a control ID. It shows `<redacted>` |

Error messages and logs show `[REDACTED]`, `[SANITIZED]`, `<redacted>` or a shortened path
instead of a token.

**What stays visible**

- Control IDs, names, descriptions and fix advice, chain names, and the text and
  values of your own controls. Don't put account IDs or names in a control that
  you share output from.
- Asset types, field names such as `storage.access.public_read`, severities,
  counts, durations, dates and regions.
- `acknowledged_by` and similar names of the people who accepted a risk.
- File names of snapshots, and the SHA-256 hash of each one. Someone who has the
  same file can tell that you used it.
- A name inside a longer key, such as `mybucket_logs`, when it looks like a field
  name.
- **Full paths, if you use `--path-mode full`.** They can contain user names,
  account IDs and project names. Don't use it for output that you share.

If an asset has the same name as a field, such as a bucket called `logging`,
that field name is masked too.

`--sanitize` changes the output, not the snapshot. Stave has no command that
masks a snapshot.

### `--path-mode`

Controls the file paths in the report: the observations and controls folders,
and the source file of each finding.

| Mode | Behavior |
|------|----------|
| `base` (default) | Only the last part: `/home/user/obs/snap.json` becomes `snap.json` |
| `full` | The whole path, also with `--sanitize` |

It works for `stave apply`, `stave diff` on two evaluation files, and `stave ci
baseline check`. Other commands refuse it.

`STAVE_PATH_MODE` stands for this flag. Error messages and logs don't follow it. They show whole paths, and
`--sanitize` always shortens them.

### Producing Shareable Output

```bash
# doctest:skip — example assumes user-supplied controls and observations
# Text output
stave apply --controls ./controls --observations ./obs --sanitize

# JSON output
stave apply --observations ./obs --format json --sanitize > report.json

# Diagnostics in JSON
stave diagnose --controls ./controls --observations ./obs --format json --sanitize
```

### Panic Output

By default, panic recovery prints a generic message without the raw panic value. Use `-vv` to include the panic details; `--sanitize` masks them like any error message.
