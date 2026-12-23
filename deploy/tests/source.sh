#!/usr/bin/env bash
# The installer builds only what was merged into main. GitHub also serves
# commits of forks and of unmerged pull requests from the same address.
# A local repository stands in for GitHub: no network and no root access.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
root=$(mktemp -d /tmp/alpha-source.XXXXXXXXXX)
trap 'rm -rf --one-file-system -- "$root"' EXIT
export HOME=$root GIT_CONFIG_NOSYSTEM=1
# shellcheck disable=SC2016
sed -n '/^cd "\$HOME"$/,/^test "\$(git rev-parse HEAD)"/p' deploy/install.sh >"$root/fetch"
grep -q 'checkout' "$root/fetch"

origin=$root/origin
git init -q -b main "$origin"
git -C "$origin" config uploadpack.allowFilter true
git -C "$origin" config uploadpack.allowAnySHA1InWant true
commit() {
    echo "$1" >"$origin/file"
    git -C "$origin" add file
    git -C "$origin" -c user.name=test -c user.email=test@example.invalid commit -q -m "$1"
    git -C "$origin" rev-parse HEAD
}
first=$(commit first)
merged=$(commit merged)
git -C "$origin" checkout -q -b proposal
unmerged=$(commit unmerged)
git -C "$origin" checkout -q main
latest=$(commit latest)
git -C "$origin" checkout -q --orphan fork
foreign=$(commit foreign)
git -C "$origin" checkout -q main

fetch() {
    rm -rf --one-file-system -- "${root:?}/home"
    mkdir "$root/home"
    env HOME="$root/home" PROJECT="file://$origin" REV="$1" bash -euo pipefail "$root/fetch" >"$root/out" 2>&1
}
for rev in "$first" "$merged" "$latest"; do
    fetch "$rev" || { cat "$root/out" >&2; exit 1; }
    [[ $(git -C "$root/home/source" rev-parse HEAD) == "$rev" ]]
    [[ $(<"$root/home/source/file") == "$(git -C "$origin" show "$rev:file")" ]]
done
for rev in "$unmerged" "$foreign" "$(printf 'b%.0s' {1..40})"; do
    if fetch "$rev"; then echo "Built a commit outside main" >&2; exit 1; fi
    grep -Fq 'нет в ветке main' "$root/out"
    # Nothing of a refused commit may be on the disk, let alone run.
    [[ ! -e $root/home/source ]]
done
echo 'Merged commits only OK'
