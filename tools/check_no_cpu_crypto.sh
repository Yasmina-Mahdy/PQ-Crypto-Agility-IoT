#!/usr/bin/env bash
# List the object files / functions of static libraries or binaries that contain dedicated CPU crypto instructions
# (AES, PMULL/PCLMUL, SHA-1/SHA-256/SHA-512/SHA-3, SM3/SM4), so the "unaccelerated baseline" claim can be checked per
# component instead of assumed. Works on aarch64/armv7 (run it ON the board, or with an ARM objdump) and on x86_64.
#
#   tools/check_no_cpu_crypto.sh [--allow REGEX] FILE...      FILE = lib.a | object.o | executable
#
# Prints one line per (object member, function) with the instruction count and the mnemonics. An archive member or
# function whose name matches --allow is listed as "allowed" (code that exists but must not be reached, e.g. libsodium's
# AES-GCM, which the HAL does not call in the baseline); anything else is a VIOLATION and the exit code is 1.
# NOTE: this shows where such instructions are in the binary. That they are never EXECUTED in the baseline is the job of
# the runtime mask (hal/sw_baseline.c for OpenSSL) and of the call graph (libsodium AES-GCM is not called).
set -euo pipefail
ALLOW='^$'
if [ "${1:-}" = "--allow" ]; then ALLOW=$2; shift 2; fi
[ $# -ge 1 ] || { sed -n 2,14p "$0"; exit 2; }
OBJDUMP=${OBJDUMP:-objdump}
MN='^(aese|aesd|aesmc|aesimc|pmull|pmull2|sha1c|sha1p|sha1m|sha1h|sha1su0|sha1su1|sha256h|sha256h2|sha256su0|sha256su1|sha512h|sha512h2|sha512su0|sha512su1|eor3|rax1|xar|bcax|sm3[a-z0-9]*|sm4e|sm4ekey|aesenc|aesenclast|aesdec|aesdeclast|aesimc|aeskeygenassist|pclmulqdq|vpclmulqdq|vaesenc|vaesenclast|vaesdec|vaesdeclast|sha1rnds4|sha1nexte|sha1msg1|sha1msg2|sha256rnds2|sha256msg1|sha256msg2|vsha512rnds2|vsha512msg1|vsha512msg2|sha1h|vsha[0-9a-z]*|vaes[a-z]*)$'
viol=0
for f in "$@"; do
  echo "== $f"
  "$OBJDUMP" -d --no-show-raw-insn "$f" 2>/dev/null | awk -v mn="$MN" -v allow="$ALLOW" '
    /^[^ ]+\.o: +file format/ { member=$1; sub(/:$/,"",member); next }
    /^[0-9a-f]+ <.*>:$/ { fn=$2; gsub(/[<>:]/,"",fn); next }
    { n=split($0, a, "\t"); if (n < 2) next; split(a[2], w, " "); op=w[1]; sub(/^[a-z]+\./,"",op)
      if (op ~ mn || w[1] ~ mn) { k=member "\t" fn; cnt[k]++; if (!(k SUBSEP w[1] in seen)) { seen[k SUBSEP w[1]]=1; ops[k]=ops[k] " " w[1] } } }
    END { bad=0; for (k in cnt) { split(k, p, "\t"); tag=(p[1] ~ allow || p[2] ~ allow) ? "allowed  " : "VIOLATION"; if (tag=="VIOLATION") bad=1
            printf "  %s %-48s %-44s %5d  %s\n", tag, p[1], p[2], cnt[k], ops[k] }
          if (!length(cnt)) print "  none: no dedicated crypto instructions in this file"; exit bad }' || viol=1
done
[ "$viol" -eq 0 ] && echo "[no-cpu-crypto] OK" || { echo "[no-cpu-crypto] VIOLATIONS found"; exit 1; }
