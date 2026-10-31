#!/bin/sh
# Proves the default (no -DRISK_V2) build of gateway.c / server.c / Makefile is unchanged versus git HEAD.
# Read-only git (git show). Three independent checks per source file:
#   1. preprocessed output (cc -E -P) identical      2. compiled object (cc -c) byte-identical
#   3. a determinism control: HEAD compiled twice gives identical objects (so check 2 means something)
# Portable-build workarounds, applied to BOTH sides: -DSIGRTMIN=SIGUSR1 (macOS has no SIGRTMIN);
# server.c at HEAD has two stray lines in run_session (`if (argc > 1) host = ...`, a merge leftover) that stop it
# compiling at all; they are deleted from BOTH copies in the scratch directory only. The repo file is never touched.
cd "$(dirname "$0")/../.." || exit 1
T=${TMPDIR:-/tmp}/rv2_ident.$$; mkdir -p "$T/old" "$T/new" "$T/ctl"; trap 'rm -rf "$T"' EXIT
INC="-I. -I./session-management -I./ca/include -I./risk_engine/include -I./Crypto/include -I/opt/homebrew/include -I/opt/homebrew/opt/openssl@3/include"
FL="-std=gnu11 -Wall -Wextra -DSIGRTMIN=SIGUSR1"
bad=0
strip_stray() { sed '/^    if (argc > 1) host = argv\[1\];$/d; /^    if (argc > 2) port = atoi(argv\[2\]);$/d' "$1" > "$2"; }
for f in gateway.c server.c; do
  git show "HEAD:$f" > "$T/old/$f.raw" || { echo "FAIL cannot read HEAD:$f"; exit 1; }
  if [ "$f" = server.c ]; then strip_stray "$T/old/$f.raw" "$T/old/$f"; strip_stray "$f" "$T/new/$f"; else cp "$T/old/$f.raw" "$T/old/$f"; cp "$f" "$T/new/$f"; fi
  cp "$T/old/$f" "$T/ctl/$f"
  # 1. preprocessed text (line markers off)
  cc $FL $INC -E -P "$T/old/$f" > "$T/old/$f.i" 2>/dev/null; cc $FL $INC -E -P "$T/new/$f" > "$T/new/$f.i" 2>/dev/null
  if cmp -s "$T/old/$f.i" "$T/new/$f.i" && [ -s "$T/old/$f.i" ]; then echo "PASS $f preprocessed output identical to HEAD"; else echo "FAIL $f preprocessed output differs"; bad=1; fi
  # 2/3. objects
  (cd "$T/old" && cc $FL $(echo $INC | sed "s# -I\./# -I$OLDPWD/#g; s#-I\. #-I$OLDPWD #") -c "$f" -o "$f.o" 2>/dev/null)
  (cd "$T/ctl" && cc $FL $(echo $INC | sed "s# -I\./# -I$OLDPWD/#g; s#-I\. #-I$OLDPWD #") -c "$f" -o "$f.o" 2>/dev/null)
  (cd "$T/new" && cc $FL $(echo $INC | sed "s# -I\./# -I$OLDPWD/#g; s#-I\. #-I$OLDPWD #") -c "$f" -o "$f.o" 2>/dev/null)
  if [ ! -s "$T/old/$f.o" ] || [ ! -s "$T/new/$f.o" ]; then echo "FAIL $f object did not compile"; bad=1; continue; fi
  if cmp -s "$T/old/$f.o" "$T/ctl/$f.o"; then echo "PASS $f control: HEAD compiled twice is byte-identical (compile is deterministic)"; else echo "FAIL $f control not deterministic - object check meaningless"; bad=1; fi
  if cmp -s "$T/old/$f.o" "$T/new/$f.o"; then echo "PASS $f object code byte-identical to HEAD (default build)"; else echo "FAIL $f object code differs from HEAD"; bad=1; fi
done
# Makefile: only additions after the original text
git show HEAD:Makefile > "$T/Makefile.old"
if [ "$(diff "$T/Makefile.old" Makefile | grep -c '^<')" = 0 ] && head -n "$(wc -l < "$T/Makefile.old")" Makefile | cmp -s - "$T/Makefile.old"; then
  echo "PASS Makefile: original text unchanged, $(( $(wc -l < Makefile) - $(wc -l < "$T/Makefile.old") )) lines appended (gateway_v2/server_v2 only)"; else echo "FAIL Makefile changed above the appended block"; bad=1; fi
# nothing else of other teams changed
for p in session-management Crypto hal trust ca client.c esp32 CMakeLists.txt; do
  if git diff --quiet HEAD -- "$p"; then echo "PASS $p untouched"; else echo "FAIL $p differs from HEAD"; bad=1; fi
done
[ $bad -eq 0 ] && echo "prove_default_identical: PASS" || { echo "prove_default_identical: FAIL"; exit 1; }
