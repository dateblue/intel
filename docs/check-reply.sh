#!/bin/sh
# Local, read-only status for the Linux service reply rule. No packet capture.
set -eu
command -v nft >/dev/null || { echo 'nft is missing'; exit 1; }
command -v ip >/dev/null || { echo 'ip is missing'; exit 1; }
tables=$(nft list tables) || { echo 'Unable to read nft tables'; exit 1; }
names=$(printf '%s\n' "$tables" | awk '$1=="table" && $2=="inet" && $3~/^sb_rust_reply_[0-9a-f]+$/ {print $3}')
[ -n "$names" ] || { echo 'No local reply table. Verify Linux auto_redirect and full TUN routing.'; exit 1; }
for t in $names; do
  printf '\n=== %s ===\n' "$t"
  nft list set inet "$t" active_tun
  nft list chain inet "$t" local_reply
done
for f in -4 -6; do
  printf '\n=== ip %s rule ===\n' "$f"
  ip "$f" rule show
done
echo 'Compare counters before and after a fresh external request. An empty set is inactive.'
