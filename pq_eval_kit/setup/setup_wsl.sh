#!/usr/bin/env bash
# One-shot setup for the software profile on Ubuntu / WSL2 Ubuntu. Run from the REPOSITORY ROOT:
#     bash eval/kit/setup/setup_wsl.sh [--skip-build] [--skip-tests]
# Idempotent: safe to re-run. Does not touch Windows, needs no root except for apt (it uses sudo for apt only).
# Writes a log to eval/setup.log. Never prints or copies key material.
set -u
SKIP_BUILD=0; SKIP_TESTS=0
for a in "$@"; do case "$a" in --skip-build) SKIP_BUILD=1;; --skip-tests) SKIP_TESTS=1;; esac; done
mkdir -p eval; LOG=eval/setup.log; : > "$LOG"
ok(){ printf '  [ok]   %s\n' "$*" | tee -a "$LOG"; }
warn(){ printf '  [WARN] %s\n' "$*" | tee -a "$LOG"; WARNED=1; }
bad(){ printf '  [FAIL] %s\n' "$*" | tee -a "$LOG"; FAILED=1; }
step(){ printf '\n== %s\n' "$*" | tee -a "$LOG"; }
WARNED=0; FAILED=0

step "1. Environment"
[ -f Makefile ] && [ -d risk_v2 ] && ok "repository root detected ($(pwd))" || { bad "run this from the repository root (Makefile and risk_v2/ not found)"; exit 1; }
grep -qi ubuntu /etc/os-release && ok "$(. /etc/os-release; echo "$PRETTY_NAME")" || warn "not Ubuntu; the code is tailored for Ubuntu"
grep -qi microsoft /proc/version && ok "running inside WSL" || ok "native Linux"
case "$(pwd)" in /mnt/*) bad "repo is on the Windows drive ($(pwd)). Clone it under ~/ (slow builds, wrong file permissions, 0600 keys fail)";; *) ok "repo is on the Linux filesystem";; esac
CR=$(grep -rIl $'\r' --include='*.sh' --include='Makefile' --include='*.py' . 2>/dev/null | grep -v '^./extern/' | head -5)
[ -z "$CR" ] && ok "no CRLF line endings in scripts" || { bad "CRLF line endings found (e.g. $(echo $CR | tr '\n' ' ')). Re-clone inside WSL, or: git config core.autocrlf false && git rm --cached -r . && git reset --hard"; }
git rev-parse --abbrev-ref HEAD >/dev/null 2>&1 && ok "git branch: $(git rev-parse --abbrev-ref HEAD)" || warn "not a git repository"
[ "$FAILED" = 1 ] && { echo "Fix the FAIL lines above, then re-run."; exit 1; }

step "2. Packages (apt)"
PKGS="build-essential cmake ninja-build autoconf automake libtool python3 python3-pip git curl zip unzip openssl libssl-dev"
MISSING=""; for p in $PKGS; do dpkg -s "$p" >/dev/null 2>&1 || MISSING="$MISSING $p"; done
if [ -n "$MISSING" ]; then
  echo "  installing:$MISSING" | tee -a "$LOG"
  (sudo apt-get update -qq && sudo apt-get install -y -qq $MISSING) >>"$LOG" 2>&1 && ok "installed" || bad "apt install failed (see $LOG)"
else ok "all present"; fi
python3 -c "import matplotlib" 2>/dev/null && ok "matplotlib present (figures)" || warn "matplotlib missing: 'sudo apt-get install -y python3-matplotlib' (only needed for make_figures.py)"
OSSL=$(openssl version | awk '{print $2}'); echo "  OpenSSL $OSSL" | tee -a "$LOG"
case "$OSSL" in 3.[5-9]*|[4-9].*) ok "OpenSSL >= 3.5 (PQ certificates work natively)";; *) warn "OpenSSL $OSSL < 3.5: PQ certificates need 'make deps-oqsprovider' (done in the build step)"; NEED_OQSPROV=1;; esac
[ "$FAILED" = 1 ] && exit 1

step "3. Build (software profile, KECCAK_HW=0)"
if [ "$SKIP_BUILD" = 1 ]; then warn "skipped (--skip-build)"; else
  git submodule update --init >>"$LOG" 2>&1 || warn "git submodule update failed (see $LOG)"
  ( make deps-liboqs deps-libsodium ) >>"$LOG" 2>&1 && ok "liboqs + libsodium" || bad "deps failed (tail $LOG)"
  if [ "${NEED_OQSPROV:-0}" = 1 ]; then make deps-oqsprovider >>"$LOG" 2>&1 && ok "oqs-provider" || bad "deps-oqsprovider failed"; fi
  make pki-demo >>"$LOG" 2>&1 && ok "demo PKI (pki/ is secret: never commit it)" || bad "pki-demo failed"
  make KECCAK_HW=0 gateway server rv2_manifest_tool ca_tool >>"$LOG" 2>&1 && ok "gateway, server, rv2_manifest_tool, ca_tool" || bad "main build failed"
  make -C risk_v2 >>"$LOG" 2>&1 && ok "risk_v2 library and tools" || bad "risk_v2 build failed"
fi
[ "$FAILED" = 1 ] && { echo "Build failed. See $LOG."; exit 1; }
grep -q '^pki/' .gitignore 2>/dev/null && ok "pki/ is git-ignored" || warn "pki/ is not in .gitignore: add it before you commit anything"

step "4. JEV reachability"
if [ -z "${JEV_URL:-}" ]; then
  warn "JEV_URL is not set. Set it to the Windows JEV server, e.g. export JEV_URL=http://<host>:8791/v1/systemone (see eval/kit/setup/NETWORK.md)"
else
  H="${JEV_URL%/v1/systemone}/health"; echo "  GET $H" | tee -a "$LOG"
  if curl -fsS -m 10 "$H" >>"$LOG" 2>&1; then ok "JEV /health answers"; else warn "JEV not reachable from here (see eval/kit/setup/NETWORK.md). Phases 0-2, 6 still work without it."; fi
fi

step "5. Tests"
python3 -I eval/kit/tests/test_kit.py >>"$LOG" 2>&1 && ok "kit self-test (10 tests)" || bad "kit self-test failed (see $LOG)"
if [ "$SKIP_TESTS" = 1 ]; then warn "repo tests skipped (--skip-tests)"; else
  ( make test-risk-e2e ) >>"$LOG" 2>&1 && ok "make test-risk-e2e" || warn "make test-risk-e2e failed (see $LOG). Check it before any run"
  ( make test-router-streams ) >>"$LOG" 2>&1 && ok "make test-router-streams" || warn "make test-router-streams failed (see $LOG)"
fi

step "Summary"
[ "$FAILED" = 1 ] && echo "FAILED. See $LOG" || { [ "$WARNED" = 1 ] && echo "Done with warnings. Read the WARN lines above." || echo "All good."; }
echo "Next: paste eval/kit/PROMPT.md into Claude Code."
exit $FAILED
