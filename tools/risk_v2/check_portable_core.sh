#!/bin/sh
# NFR-9: the risk_v2 core (everything outside src/adapters, optional, tools) is plain ISO C11:
#  1. it includes only ISO C standard headers,
#  2. it compiles with -std=c11 -pedantic-errors and NO POSIX/feature macros,
#  3. it calls no OS function (files, threads, clock) directly - those live behind src/adapters.
cd "$(dirname "$0")/../../risk_v2" || exit 1
ISO='assert.h|ctype.h|errno.h|float.h|inttypes.h|limits.h|math.h|stdarg.h|stdbool.h|stddef.h|stdint.h|stdio.h|stdlib.h|string.h|time.h'
CORE="src/core src/registry src/engine src/rekey src/wire"
fail=0
bad=$(grep -hn '#include <' $(for d in $CORE; do ls $d/*.c $d/*.h 2>/dev/null; done) include/*.h | grep -Ev "#include <($ISO)>")
[ -n "$bad" ] && { echo "FAIL non-ISO include in core:"; echo "$bad"; fail=1; }
os=$(grep -n 'pthread_\|clock_gettime\|fopen\|opendir\|mmap\|socket(\|getenv\|fork(' $(for d in $CORE; do ls $d/*.c 2>/dev/null; done))
[ -n "$os" ] && { echo "FAIL OS call in core:"; echo "$os"; fail=1; }
for f in $(for d in $CORE; do ls $d/*.c; done); do
  cc -std=c11 -pedantic-errors -Wall -Wextra -Werror -Iinclude -fsyntax-only "$f" 2>/tmp/rv2_pc.$$ || { echo "FAIL strict C11: $f"; cat /tmp/rv2_pc.$$; fail=1; }
done
rm -f /tmp/rv2_pc.$$
[ $fail = 0 ] && echo "check_portable_core: PASS (ISO C11, no OS calls, no feature macros)" || exit 1
