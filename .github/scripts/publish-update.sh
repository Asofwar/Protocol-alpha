#!/usr/bin/env bash
# Puts the update file of a release where the clients look for it (ROADMAP
# T-26.5, docs/updates.md): the asset `clients-v1` of the permanent release
# `updates`. From then on the clients install the version.
#
# usage: publish-update.sh <clients-v1>
#
# Runs after the release itself is out, and may run again. Needs gh with
# GH_TOKEN and GITHUB_REPOSITORY, curl and jq. The file was checked by
# sign-update.sh; this script only refuses to go back to an older version.

set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <clients-v1>" >&2
    exit 2
fi
file="$1"
if [[ "$(basename "$file")" != clients-v1 ]]; then
    echo "the clients ask for clients-v1, not for $(basename "$file")" >&2
    exit 2
fi
repo="${GITHUB_REPOSITORY:?}"
: "${GH_TOKEN:?}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

version_of() { tail -n +2 "$1" | jq -er .version; }
version="$(version_of "$file")"

# Clients that find a version but not its package only report an error.
tail -n +2 "$file" | jq -er '.files[].url' | tr -d '\r' > "$work/urls"
while read -r url; do
    curl -fsSIL --retry 5 --retry-all-errors -o /dev/null "$url"
    echo "$url: ok"
done < "$work/urls"

# Listing instead of `gh release view`: a failed request must not look like
# a release that is not there.
releases="$(gh api --paginate "repos/$repo/releases" --jq '.[].tag_name')"
if grep -qx updates <<<"$releases"; then
    assets="$(gh release view updates --repo "$repo" --json assets --jq '.assets[].name')"
    if grep -qx clients-v1 <<<"$assets"; then
        gh release download updates --repo "$repo" --pattern clients-v1 --dir "$work"
        old="$(version_of "$work/clients-v1")"
        if [[ "$(printf '%s\n' "$old" "$version" | sort -V | tail -n 1)" != "$version" ]]; then
            echo "clients already get $old, which is newer than $version" >&2
            exit 1
        fi
    fi
else
    # A pre-release, so that GitHub never shows it as the latest version.
    gh release create updates --repo "$repo" --prerelease --latest=false \
        --title "Файл обновления клиентов" \
        --notes "Служебный выпуск: отсюда приложения узнают о новой версии. Скачивать здесь нечего, установщики лежат в обычных выпусках. Как это устроено, сказано в docs/updates.md."
fi
gh release upload updates "$file" --repo "$repo" --clobber

# What a client gets, without a token.
for _ in {1..12}; do
    if curl -fsSL -o "$work/public" "https://github.com/$repo/releases/download/updates/clients-v1" &&
        cmp -s "$work/public" "$file"; then
        echo "clients now get $version"
        exit 0
    fi
    sleep 5
done
echo "uploaded, but the public address does not serve the new file" >&2
exit 1
