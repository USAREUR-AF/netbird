#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
# SPDX-License-Identifier: Apache-2.0
#
# upstream-base.sh <base-sha> <head-sha>
#
# Prints the commit the leak gate diffs a pull request against.
#
# A pull request that merges an upstream NetBird release brings in every line
# upstream wrote since the fork's last sync. Those lines are not the fork's to
# answer for, and scanning them as the fork's own fails the gate on upstream
# test fixtures. So when the pull request merges an upstream tag, the scan base
# is that tag: diffing <tag>...<head> yields every line the head carries that
# upstream does not, which covers every line the fork adds (the merge's own
# conflict resolutions included) and none that upstream wrote.
#
# Only a commit that a tag of the upstream repository points at can become the
# base. The tags are fetched from UPSTREAM_URL here, never taken from the pull
# request, so a pull request cannot hide a line behind a commit it made itself
# and merged.
#
# Rules:
#   - the candidate tags are the upstream tags reachable from <head> and not
#     from <base> (the ones this pull request brings in);
#   - none: print <base> (an ordinary pull request);
#   - one newest (every other candidate is its ancestor): print its commit;
#   - several that are not in line with each other: exit 2, the gate fails
#     closed and the pull request merges one upstream line at a time.
#
# Exit: 0 with the base on stdout; 2 on a usage error, a failed fetch, or
# tags not in line.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: upstream-base.sh <base-sha> <head-sha>" >&2
  exit 2
fi
base=$1
head=$2
url=${UPSTREAM_URL:-https://github.com/netbirdio/netbird.git}
ns=refs/leak-gate/upstream-tags

if ! git fetch --no-tags --quiet "$url" "+refs/tags/*:${ns}/*"; then
  echo "upstream-base: fetching the tags of ${url} failed" >&2
  exit 2
fi

mapfile -t tips < <(
  git for-each-ref --merged "$head" --no-merged "$base" --format='%(refname)' "$ns" \
    | while read -r ref; do git rev-parse "${ref}^{commit}"; done \
    | sort -u
)

if [ "${#tips[@]}" -eq 0 ]; then
  echo "$base"
  exit 0
fi

mapfile -t newest < <(git merge-base --independent "${tips[@]}")
if [ "${#newest[@]}" -ne 1 ]; then
  echo "upstream-base: the pull request brings in ${#newest[@]} upstream tags that are not in line" \
    "with each other; merge one upstream line at a time" >&2
  exit 2
fi

tag=$(git for-each-ref --points-at "${newest[0]}" --format='%(refname:lstrip=3)' "$ns" | head -n1)
echo "upstream-base: the pull request merges upstream ${tag:-${newest[0]}}; scanning what the fork adds over it" >&2
echo "${newest[0]}"
