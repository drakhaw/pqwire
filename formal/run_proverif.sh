#!/usr/bin/env bash
# Install ProVerif (if missing) and check that every query of the model holds.
#   ./formal/run_proverif.sh
# Exit code 0 = all queries true.
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v proverif >/dev/null; then
  echo "ProVerif not found. Install one of these ways, then re-run:"
  echo "  opam:   sudo apt install -y opam && opam init -y --disable-sandboxing && eval \$(opam env) && opam install -y proverif"
  echo "  macOS:  brew install opam && opam init -y && eval \$(opam env) && opam install -y proverif"
  echo "  binary: https://bblanche.gitlabpages.inria.fr/proverif/"
  exit 2
fi

proverif --version 2>/dev/null | head -1 || true
log=$(mktemp)
proverif handshake.pv | tee "$log" | grep -E "^RESULT" || true
total=$(grep -c "^RESULT" "$log" || true)
ok=$(grep -E "^RESULT" "$log" | grep -c "is true" || true)
echo "----"
echo "$ok / $total queries proved (expected 5 / 5)"
if [ "$total" -eq 5 ] && [ "$ok" -eq 5 ]; then exit 0; fi
echo "Not all queries proved. Look at the attack trace above (or run: proverif -graph out handshake.pv)."
exit 1
