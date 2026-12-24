# Sourced by the demo scripts: where things are, wherever this app lives
# (stave-labs/workshop/emulator/apps/privesc or stave/examples/apps/privesc).
#   app        this module's root
#   stave      the Stave checkout go.mod's replace line points at
#   lib        the transform library (its replace line)
#   stave_labs the stave-labs checkout: the emulator's docker-compose.yml and
#              the vendored Bishop Fox labs. Override with STAVE_LABS.
app="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
stave="$(cd "$app/$(sed -n 's|^replace github.com/sufield/stave => ||p' "$app/go.mod")" && pwd)"
lib="$(cd "$app/$(sed -n 's|^replace github.com/sufield/transform => ||p' "$app/go.mod")" && pwd)"
if [ -n "${STAVE_LABS:-}" ]; then
  stave_labs="$STAVE_LABS"
else
  for d in "$app/../../../.." "$stave/../stave-labs"; do
    [ -d "$d/02-infrastructure/iam-vulnerable" ] && { stave_labs="$(cd "$d" && pwd)"; break; }
  done
fi
: "${stave_labs:?stave-labs not found; set STAVE_LABS to its checkout}"
