#!/usr/bin/env bash
# Refresh assets/mac-vendors.txt from the IEEE OUI registry.
#
# The registry is downloaded here and committed, rather than fetched at run
# time: a port scanner that needs the internet to name a MAC address would be
# useless on the air-gapped networks it is most useful on.
#
# Idempotent: the same registry produces the same file byte for byte.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/assets/mac-vendors.txt"
base=https://standards-oui.ieee.org

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# MA-L, MA-M and MA-S. The assignment is 6, 7 or 9 hex digits respectively, and
# a MAC carries all twelve, so the longest matching assignment is the right
# answer — hence all three registries rather than MA-L alone.
for path in oui/oui.csv oui28/mam.csv oui36/oui36.csv; do
  curl -fsSL "$base/$path" -o "$tmp/$(basename "$path")"
done

for csv in oui.csv mam.csv oui36.csv; do
  python3 - "$tmp/$csv" <<'PY'
import csv
import sys

with open(sys.argv[1], newline="", encoding="utf-8", errors="replace") as fh:
    for row in csv.DictReader(fh):
        prefix = (row.get("Assignment") or "").strip().upper()
        # A prefix that is not 6, 7 or 9 hex digits is unusable, and so is a
        # name that is blank. A name with a newline in it would break the
        # one-line-per-prefix format, so whitespace is collapsed away.
        if len(prefix) not in (6, 7, 9) or any(c not in "0123456789ABCDEF" for c in prefix):
            continue
        name = " ".join((row.get("Organization Name") or "").split())
        if name:
            print(f"{prefix}\t{name}")
PY
done | LC_ALL=C sort -u >"$out"

printf '%s: %s prefixes, %s\n' \
  "${out#"$root"/}" "$(wc -l <"$out")" "$(du -h "$out" | cut -f1)"
