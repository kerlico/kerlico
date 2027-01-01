#!/usr/bin/env bash
# Run on the matching Linux architecture from a tagged checkout with submodules.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
tag=${1:?Pass the main release tag}
arch=$(uname -m)
if [[ $(uname -s) != Linux || ! $arch =~ ^(aarch64|x86_64)$ ]]; then
    echo "check_release.sh requires Linux x86_64 or aarch64 (got $(uname -s) $arch)" >&2
    exit 1
fi
part='(0|[1-9][0-9]*)'
if [[ ! $tag =~ ^v${part}[.]${part}[.]${part}$ ]]; then
    echo "invalid release tag: $tag" >&2
    exit 1
fi
if [[ $(git rev-parse HEAD) != "$(git rev-parse "$tag^{commit}")" ]]; then
    echo "HEAD does not match $tag" >&2
    exit 1
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
read -r -a modules <<< "$(sed -n 's/^set(KERLICO_PROTOCOLS \(.*\))$/\1/p' CMakeLists.txt)"
[[ ${#modules[@]} -gt 0 ]]

check_binary() {
    local repo=$1 version=$2 executable=$3 expected=$4
    local base="https://github.com/kerlico/$repo/releases/download/$version"
    local file="$executable-linux-$arch" directory="$work/$repo"
    mkdir "$directory"
    (
        cd "$directory"
        for asset in "$file" SHA256SUMS; do
            curl --fail --silent --show-error --location --retry 3 "$base/$asset" -o "$asset"
        done
        # Accept exactly one checksum for the selected binary (text or binary mode).
        awk -v file="$file" '
            { sub(/\r$/, "") }
            NF == 2 && length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/ && ($2 == file || $2 == "*" file) {
                print $1 "  " file
                hits++
            }
            END { exit hits != 1 }
        ' SHA256SUMS > selected.sha256
        sha256sum -c selected.sha256
        chmod +x "$file"
        actual=$("./$file" --version)
        echo "$actual"
        [[ $actual == "kerlico-server ${version#v} (modules: $expected)" ]]
    )
}

expected_modules=$(IFS=,; echo "${modules[*]}")
check_binary kerlico "$tag" kerlico-server "$expected_modules"
for name in "${modules[@]}"; do
    [[ $name =~ ^[a-z][a-z0-9_]*$ ]]
    pin=$(git rev-parse "HEAD:protocols/$name")
    if [[ $(git -C "protocols/$name" rev-parse HEAD) != "$pin" ]]; then
        echo "protocols/$name checkout does not match pinned commit $pin" >&2
        exit 1
    fi
    # Match lightweight tags and peeled annotated tags, even after a later release.
    version=$(git ls-remote --tags "https://github.com/kerlico/$name.git" 'v*' |
        awk -v pin="$pin" -v re="^v${part}[.]${part}[.]${part}$" '
            $1 == pin {
                tag = $2
                sub(/^refs\/tags\//, "", tag)
                sub(/\^[{][}]$/, "", tag)
                if (tag ~ re) print tag
            }
        ' | sort -V | tail -1)
    if [[ -z $version ]]; then
        echo "no published release tag found in kerlico/$name for commit $pin" >&2
        exit 1
    fi
    check_binary "$name" "$version" "kerlico-$name-server" "$name"
    example="protocols/$name/examples/config.json"
    "$work/$name/kerlico-$name-server-linux-$arch" -t -c "$example"
    "$work/kerlico/kerlico-server-linux-$arch" -t -c "$example"
done
