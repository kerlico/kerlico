#!/usr/bin/env bash
# Run on the matching Linux architecture from a tagged checkout with submodules.
set -euo pipefail

tag=${1:?Pass the main release tag}
arch=$(uname -m)
[[ $(uname -s) == Linux && $arch =~ ^(aarch64|x86_64)$ ]]
[[ $tag =~ ^v[0-9]+[.][0-9]+[.][0-9]+$ ]]
[[ $(git rev-parse HEAD) == "$(git rev-parse "$tag^{commit}")" ]]
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
modules=$(sed -n 's/^set(KERLICO_PROTOCOLS \(.*\))$/\1/p' CMakeLists.txt)
[[ -n $modules ]]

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
        # Accept exactly one checksum for the selected binary.
        awk -v file="$file" '$2 == file {print $1 "  " file; hits++} END {exit hits != 1}' \
            SHA256SUMS > selected.sha256
        sha256sum -c selected.sha256
        chmod +x "$file"
        actual=$("./$file" --version)
        echo "$actual"
        [[ $actual == "kerlico-server ${version#v} (modules: $expected)" ]]
    )
}

check_binary kerlico "$tag" kerlico-server "${modules// /,}"
for name in $modules; do
    [[ $name =~ ^[a-z][a-z0-9_]*$ ]]
    pin=$(git rev-parse "HEAD:protocols/$name")
    [[ $(git -C "protocols/$name" rev-parse HEAD) == "$pin" ]]
    # Match lightweight tags and peeled annotated tags, even after a later release.
    version=$(git ls-remote --tags "https://github.com/kerlico/$name.git" 'v*' |
        awk -v pin="$pin" '$1 == pin {print $2}' |
        sed -E 's@^refs/tags/@@;s/\^\{\}$//' |
        grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1)
    check_binary "$name" "$version" "kerlico-$name-server" "$name"
    example="protocols/$name/examples/config.json"
    "$work/$name/kerlico-$name-server-linux-$arch" -t -c "$example"
    "$work/kerlico/kerlico-server-linux-$arch" -t -c "$example"
done
