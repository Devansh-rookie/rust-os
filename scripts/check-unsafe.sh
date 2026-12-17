#!/bin/sh
# Unsafe ratchet. Fails when
#   1. an unsafe block or unsafe impl has no "SAFETY:" comment on the same line or in the
#      comment lines directly above it, or an unsafe fn has neither that nor a "# Safety" doc section, or
#   2. the number of unsafe sites grew past scripts/unsafe-baseline.txt (lower the baseline when it shrinks;
#      raising it needs a reviewer to accept the new unsafe code on purpose).
# "unsafe extern" declaration blocks are counted but need no comment. Scans kernel/, libs/, userland/ and fuzz/ Rust sources outside target directories. Comment-only mentions
# of the word are ignored. Usage: scripts/check-unsafe.sh [--update-baseline]
set -eu
cd "$(dirname "$0")/.."
baseline_file=scripts/unsafe-baseline.txt
report=$(mktemp)
trap 'rm -f "$report"' EXIT

find kernel libs userland fuzz -name '*.rs' -not -path '*/target/*' | LC_ALL=C sort | while IFS= read -r f; do
  awk -v file="$f" '
    function trim(s) { sub(/^[ \t]+/, "", s); return s }
    {
      line = $0
      t = trim(line)
      code = line
      sub(/\/\/.*$/, "", code) # drop the trailing comment so words in comments do not count
      # a function-pointer type such as `unsafe extern "C" fn()` in a cast or a signature is not an unsafe site
      gsub(/unsafe[ \t]+(extern[ \t]+"[^"]*"[ \t]+)?fn[ \t]*\(/, "fn(", code)
      is_comment = (t ~ /^\/\//)
      if (!is_comment && code ~ /(^|[^A-Za-z0-9_"])unsafe[ \t]*(\{|fn[ \t]|impl[ \t<]|extern[ \t]|trait[ \t])/) {
        is_fn = (code ~ /unsafe[ \t]+(extern[ \t]+"[^"]*"[ \t]+)?fn[ \t]/ || code ~ /unsafe[ \t]+trait[ \t]/)
        is_ext = (code ~ /unsafe[ \t]+extern[ \t]+"[^"]*"[ \t]*\{/) # foreign declarations: nothing is asserted until they are called
        ok = (line ~ /SAFETY:/) || is_ext
        # walk upwards over comment, attribute and blank-free lines directly above
        for (i = n; i >= 1 && !ok; i--) {
          p = trim(prev[i])
          if (p ~ /^\/\// || p ~ /^#\[/ || p ~ /^\*/ || p ~ /^\/\*/) {
            if (p ~ /SAFETY:/ || (is_fn && p ~ /# Safety/)) ok = 1
          } else if (p ~ /^(let|if|else|match|return|[A-Za-z_][A-Za-z0-9_]*[ \t]*[=:(]|[{}()])/ || p == "") {
            # a statement or opener that the comment may sit above: keep looking one more line only
            if (i == n) continue
            break
          } else break
        }
        printf "%s:%d:%s\n", file, NR, ok ? "ok" : "MISSING"
      }
      prev[++n] = line
      if (n > 12) { for (k = 1; k <= 12; k++) prev[k] = prev[k + n - 12]; n = 12 }
    }
  ' "$f"
done >"$report"

total=$(wc -l <"$report" | tr -d ' ')
missing=$(grep -c ':MISSING$' "$report" || true)
if [ "${1:-}" = "--update-baseline" ]; then
  echo "$total" >"$baseline_file"
  echo "check-unsafe: baseline set to $total"
  exit 0
fi
status=0
if [ "$missing" -ne 0 ]; then
  echo "check-unsafe: $missing unsafe site(s) without a SAFETY comment:"
  grep ':MISSING$' "$report" | sed 's/:MISSING$//'
  status=1
fi
base=$(tr -d ' \n' <"$baseline_file")
case "$base" in ''|*[!0-9]*) echo "check-unsafe: $baseline_file must hold one number"; exit 1 ;; esac
if [ "$total" -gt "$base" ]; then
  echo "check-unsafe: unsafe sites grew from $base to $total; justify the new unsafe code and run scripts/check-unsafe.sh --update-baseline"
  status=1
fi
[ "$status" -eq 0 ] && echo "check-unsafe: $total unsafe sites, all documented (baseline $base)"
exit "$status"
