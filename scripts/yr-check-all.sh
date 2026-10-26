#!/usr/bin/env bash
# Run `yr check` (YARA-X) on every .yar file in the repo.
# Exit 1 if any file has errors. With --strict, warnings also fail.
#
#   scripts/yr-check-all.sh [--strict] [dir ...]
set -euo pipefail

strict=0
dirs=()
for arg in "$@"; do
  case "$arg" in
    --strict) strict=1 ;;
    *) dirs+=("$arg") ;;
  esac
done

root="$(cd "$(dirname "$0")/.." && pwd)"
[ ${#dirs[@]} -eq 0 ] && dirs=("$root")

if ! command -v yr >/dev/null 2>&1; then
  echo "yr (yara-x-cli) not found in PATH" >&2
  exit 127
fi

failed=0
warned=0
count=0
while IFS= read -r -d '' f; do
  count=$((count + 1))
  if out="$(yr check "$f" 2>&1)"; then
    if grep -q '^warning' <<<"$out"; then
      warned=$((warned + 1))
      echo "$out"
    else
      echo "[ PASS ] ${f#"$root"/}"
    fi
  else
    failed=$((failed + 1))
    echo "$out"
  fi
done < <(find "${dirs[@]}" -type f \( -name '*.yar' -o -name '*.yara' \) \
           -not -path '*/node_modules/*' -not -path '*/.git/*' -not -path '*/dist/*' -print0 | sort -z)

echo "checked $count file(s): $failed with errors, $warned with warnings"
if [ "$failed" -gt 0 ]; then exit 1; fi
if [ "$strict" -eq 1 ] && [ "$warned" -gt 0 ]; then exit 1; fi
exit 0
