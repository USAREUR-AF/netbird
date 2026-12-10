# Upstream syncs

The fork takes each upstream NetBird release by merging its tag into a sync
branch and opening a pull request to main. Main requires every commit on it
to carry a signature GitHub verifies, and upstream history holds unsigned
commits, so a sync pull request lands on main as one squashed commit. The
squash keeps the code, but upstream's history does not reach main, so Git
cannot find the merge base of the next sync by itself. Each sync is
therefore recorded here.

| Upstream tag | Upstream commit | Fork pull request |
|---|---|---|
| v0.85.0 | `1cbd780bbed539a0e8bd2f62b201110f9f81ba8c` | #16 |

## The next sync

Make Git see the squashed commit of the last sync as a merge of the upstream
commit recorded above, then merge the new tag. The replacement stays in the
local clone and is never pushed.

```sh
git fetch https://github.com/netbirdio/netbird.git --tags
sq=<the squashed sync commit on main>
git replace --graft "$sq" "$sq^" <upstream commit from the last row>
git switch -c sync/<new tag> origin/main
git merge --no-ff <new tag>
git replace -d "$sq"
```

Without the replacement the merge base is the sync before the last one, and
the merge conflicts again on everything the last sync resolved. Add a row
for the new tag in the sync pull request.
