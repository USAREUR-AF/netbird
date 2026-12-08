#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
# SPDX-License-Identifier: Apache-2.0
#
# test-upstream-base.sh <scan-diff.py>
#
# Tests upstream-base.sh with the leak gate's scanner on throw-away
# repositories: an "upstream" with release tags and a fork that merges them.
# Upstream's new lines carry a hit; the fork's own lines are clean unless a
# case plants one. Exit 0 when every case holds.
set -euo pipefail

scanner=$(realpath "${1:?usage: test-upstream-base.sh <scan-diff.py>}")
here=$(cd "$(dirname "$0")" && pwd)
pick="${here}/upstream-base.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

needle="zz-upstream-base-test.invalid"
printf '%s\n' "$needle" >"${work}/needles"
key="AKIA$(printf 'Q%.0s' $(seq 16))"
fails=0

g() { git -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false -c tag.gpgsign=false "$@"; }
check() { # check <name> <want> <got>
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: want $2, got $3"; fails=$((fails + 1)); fi
}
scan() { # scan <base> <head> -> scanner exit code
  local rc=0
  python3 "$scanner" --repo . --base "$1" --head "$2" --messages --needles-file "${work}/needles" \
    >"${work}/out" 2>&1 || rc=$?
  echo "$rc"
}

# upstream: v1, then v2 adds a fixture line with a shape hit; v1.1 on a side line
g init -q -b main "${work}/up"
cd "${work}/up"
echo "upstream one" >up.txt; g add -A; g commit -q -m "up one"; g tag -a v1 -m v1
echo "upstream fixture ${key}" >>up.txt; g add -A; g commit -q -m "up two"; g tag -a v2 -m v2
g checkout -q -b side v1
echo "side release" >side.txt; g add -A; g commit -q -m "side"; g tag v1.1
g checkout -q main

# fork: clone of upstream at v1 plus a fork commit
g clone -q --no-tags "${work}/up" "${work}/fork"
cd "${work}/fork"
g reset -q --hard "$(git -C "${work}/up" rev-parse 'v1^{commit}')"
echo "fork line" >fork.txt; g add -A; g commit -q -m "fork one"
base=$(git rev-parse HEAD)
export UPSTREAM_URL="${work}/up"
v2=$(git -C "${work}/up" rev-parse 'v2^{commit}')

# 1. an ordinary pull request: the base is the pull request's base
g checkout -q -b plain "$base"
echo "fork two" >>fork.txt; g add -A; g commit -q -m "fork two"
check "ordinary pr: base unchanged" "$base" "$("$pick" "$base" HEAD 2>/dev/null)"
check "ordinary pr: clean" 0 "$(scan "$("$pick" "$base" HEAD 2>/dev/null)" HEAD)"

# 2. a sync that merges v2: upstream's hit is not the fork's
g checkout -q -b sync "$base"
g fetch -q --no-tags "${work}/up" "+refs/tags/v2:refs/tmp/v2"
g merge -q --no-ff --no-edit refs/tmp/v2
check "sync: base is the upstream tag" "$v2" "$("$pick" "$base" HEAD 2>/dev/null)"
check "sync: the old base sees upstream's hit" 1 "$(scan "$base" HEAD)"
check "sync: clean over the upstream tag" 0 "$(scan "$v2" HEAD)"
sync=$(git rev-parse HEAD)

# 3. a planted hit in a fork-added line after the merge still fails
echo "fork adds ${key}" >>fork.txt; g add -A; g commit -q -m "fork plant"
check "planted shape in a fork line fails" 1 "$(scan "$("$pick" "$base" HEAD 2>/dev/null)" HEAD)"
only=no
if grep -q '^fork.txt:' "${work}/out" && ! grep -q '^up.txt:' "${work}/out"; then only=yes; fi
check "planted shape: the hit names the fork file only" yes "$only"

# 4. a planted name inside the merge commit itself (a conflict resolution) fails
g checkout -q -b sync-amend "$sync"
echo "resolved with ${needle}" >>up.txt; g add -A; g commit -q --amend --no-edit
check "planted name in the merge commit fails" 1 "$(scan "$("$pick" "$base" HEAD 2>/dev/null)" HEAD)"

# 5. a merged commit no upstream tag points at is not a base
g checkout -q -b own "$base"
g checkout -q -b own-side "$base"
echo "hidden ${key}" >hidden.txt; g add -A; g commit -q -m "own side"
g checkout -q own
g merge -q --no-ff --no-edit own-side
check "own merged commit: base unchanged" "$base" "$("$pick" "$base" HEAD 2>/dev/null)"
check "own merged commit: its hit fails" 1 "$(scan "$("$pick" "$base" HEAD 2>/dev/null)" HEAD)"

# 6. two upstream tags not in line: fail closed
g checkout -q -b two "$sync"
g fetch -q --no-tags "${work}/up" "+refs/tags/v1.1:refs/tmp/v1.1"
g merge -q --no-ff --no-edit refs/tmp/v1.1
rc=0; "$pick" "$base" HEAD >/dev/null 2>&1 || rc=$?
check "two upstream lines: exit 2" 2 "$rc"

# 7. upstream unreachable: fail closed
rc=0; UPSTREAM_URL="${work}/nowhere" "$pick" "$base" HEAD >/dev/null 2>&1 || rc=$?
check "upstream unreachable: exit 2" 2 "$rc"

if [ "$fails" -ne 0 ]; then
  echo "${fails} case(s) failed"
  exit 1
fi
echo "all cases ok"
