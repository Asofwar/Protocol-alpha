#!/usr/bin/env bash
# Offline Linux PGO build. Train between the two stages in a private cascade.
set -euo pipefail
umask 077
die() { echo "$1" >&2; exit 1; }
[[ $# == 2 && ($1 == prepare || $1 == finish) && -n $2 && ! -L $2 ]] ||
    die 'Usage: bash scripts/build-pgo.sh prepare|finish DIR'
out=$(realpath -m -- "$2")
cd "$(dirname "$0")/.."
[[ $out != "$PWD/crates/"* && $out != *["'%"$'\r\n']* ]] ||
    die 'Choose a build directory outside crates without apostrophes, % or line breaks'

export LC_ALL=C CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
unset RUSTC CARGO_BUILD_RUSTC CARGO_BUILD_RUSTC_WRAPPER CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER
rust=$(rustc -vV)
host=$(awk '/^host:/ {print $2}' <<<"$rust")
pin=$(awk -F'"' '/^channel *=/ {print $2}' rust-toolchain.toml)
llvm=$(awk '/^LLVM version:/ {print $3}' <<<"$rust")
[[ $host == *-linux-* && -n $pin && -n $llvm ]] || die 'Expected a pinned Linux toolchain'
grep -Fxq "release: $pin" <<<"$rust" || die 'Use the pinned Rust release'
key=${host^^}
unset "CARGO_TARGET_${key//-/_}_RUSTFLAGS"
sysroot=$(rustc --print sysroot)
prof=${LLVM_PROFDATA:-"$sysroot/lib/rustlib/$host/bin/llvm-profdata"}
[[ -x $prof && -f $prof ]] || die 'Set LLVM_PROFDATA to the installed llvm-profdata path'
export LD_LIBRARY_PATH="$sysroot/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
version=$("$prof" --version)
[[ $(awk '/LLVM version / {split($3,v,"-"); print v[1]}' <<<"$version") == "$llvm" ]] ||
    die 'llvm-profdata must match the LLVM version of rustc'

# Include embedded assets and the toolchain. Recompute the list to catch new files.
inputs() {
    printf '%s\n%s\n' "$rust" "$version"
    cargo -V
    sha256sum Cargo.toml Cargo.lock rust-toolchain.toml .cargo/config.toml \
        apps/desktop/icons/protocol-alpha.{svg,png} docs/panel-licenses.txt \
        deploy/units/alpha-certificate.service
    find crates -type f -print0 | sort -z | xargs -0 sha256sum
}
verify() {
    inputs | cmp -s "$out/inputs" - || die 'Build inputs changed'
}
verify_profiles() {
    (cd "$out" && printf '%s\n' "$profile_hashes" | sha256sum --check --quiet) ||
        die 'Training profiles changed'
}
build() {
    local name=$1 extra=${2:-} dir="$out/target-$1"
    local args=(--frozen --release --target "$host" --target-dir "$dir" -p alpha-cli --bin alpha)
    mkdir "$dir"
    # Cargo can keep intermediate artifacts outside --target-dir.
    local -x CARGO_BUILD_BUILD_DIR="$dir"
    # Cargo appends array entries. RUSTFLAGS would replace the repository flags.
    if [[ -n $extra ]]; then args+=(--config "build.rustflags=['$extra']"); fi
    cargo rustc "${args[@]}" -- --print cfg | sort >"$dir/cfg"
    grep -Fxq poly1305_force_soft "$dir/cfg" || die 'Missing the workspace build flags'
    [[ $name == base ]] || cmp -s "$out/target-base/cfg" "$dir/cfg" || die 'Build cfg differs from the baseline'
    cargo build "${args[@]}"
    verify
    if [[ $name == pgo ]]; then verify_profiles; fi
    [[ ! -e $out/$name && ! -L $out/$name ]] || die 'Refusing to overwrite a binary'
    cp "$dir/$host/release/alpha" "$out/$name"
}

if [[ $1 == prepare ]]; then
    mkdir "$out"
    mkdir "$out/raw"
    inputs >"$out/inputs"
    build base
    build train "-Cprofile-generate=$out/raw"
    (cd "$out" && sha256sum base train target-base/cfg inputs >prepared.sha256)
    exit 0
fi

[[ -d $out && -O $out && -d $out/raw && ! -L $out/raw ]] || die 'Expected a prepared directory'
verify
(cd "$out" && sha256sum base train target-base/cfg inputs | cmp -s prepared.sha256 -) ||
    die 'Prepared files changed'
shopt -s nullglob dotglob
raw=("$out/raw"/*)
[[ ${#raw[@]} == 4 ]] || die 'Expected exactly four raw profiles'
for file in "$out/raw"/{l1,r1,l2,r2}.profraw; do
    [[ -f $file && -s $file && ! -L $file ]] || die 'Missing or invalid raw profile'
done
profile_hashes=$(cd "$out" && sha256sum raw/{l1,l2,r1,r2}.profraw)
mkdir "$out/profile"
merged="$out/profile/merged.profdata"
"$prof" merge -o "$merged" "${raw[@]}" 2>"$out/profile/merge.log" ||
    die 'Cannot merge training profiles'
[[ -s $merged && ! -s $out/profile/merge.log ]] || die 'Check profile/merge.log'
profile_hashes+=$'\n'$(cd "$out" && sha256sum profile/merged.profdata)
"$prof" show "$merged" >"$out/profile/stats"
grep -Eq '^Maximum function count: [1-9][0-9]*$' "$out/profile/stats" ||
    die 'No training activity'
verify_profiles
build pgo "-Cprofile-use=$merged"
(cd "$out" && { printf '%s\n' "$profile_hashes"; sha256sum pgo; } >profiles.sha256)
(cd "$out" && sha256sum base pgo >builds.sha256 && sha256sum -c builds.sha256)
