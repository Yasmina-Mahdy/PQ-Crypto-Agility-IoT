#!/bin/sh
# (a) every ID in REQUIREMENTS.md has a STATUS.md row, (b) Done rows have evidence,
# (c) evidence `test_*` names exist in test sources and `path/with/slash` files exist.
cd "$(dirname "$0")/../.." || exit 1
F=$(mktemp); trap 'rm -f "$F"' EXIT
R=docs/risk_v2/REQUIREMENTS.md; S=docs/risk_v2/STATUS.md; bad=0
for id in $(grep -E '^### ' "$R" | sed 's/^### //'); do
  grep -q "^| $id |" "$S" || { echo "FAIL (a) no STATUS row for $id"; bad=$((bad+1)); }
done
grep -E '^\| ' "$S" | grep -v '^| ID ' | grep -v '^|---' | while IFS='|' read -r _ id _ _ _ status ev _; do
  id=$(echo $id); status=$(echo $status); ev=$(echo "$ev" | sed 's/^ *//;s/ *$//')
  [ "$status" = "Done" ] || continue
  [ -n "$ev" ] || { echo "FAIL (b) $id is Done with empty evidence"; echo x >> "$F"; continue; }
  for t in $(echo "$ev" | grep -o '`[^`]*`' | tr -d '`'); do
    case "$t" in
      */*) [ -e "$t" ] || { echo "FAIL (c) $id: file $t not found"; echo x >> "$F"; } ;;
      *)   grep -rq "$t" tests/risk_v2 risk_v2/tests 2>/dev/null || { echo "FAIL (c) $id: test $t not in test sources"; echo x >> "$F"; } ;;
    esac
  done
done
bad=$((bad+$(wc -l < "$F")))
[ $bad -eq 0 ] && echo "status_check: PASS ($(grep -c '^### ' "$R") IDs)" || { echo "status_check: FAIL ($bad)"; exit 1; }
