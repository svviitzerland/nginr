#!/usr/bin/env bash
# Builds nginr for a release: build.sh <target> <file>
#
# Twice, because the compiler can put what a busy server uses close together once it knows
# what that is. That saves up to a third of the CPU time. The first build counts, and
# `tests/load.rs` keeps it busy. Both have to be made in the same way: the names of all
# functions depend on it, and with other names nothing of what was counted is found.
#
# Needs `rustup component add llvm-tools`, and Docker for the static ones.
set -euo pipefail
target=$1 file=$2
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/profile" "$dir/counts"

# What cargo makes the names of our functions from
names() { grep -aoE -- '--crate-name nginr .*' "$1" | grep -oE 'metadata=[0-9a-f]+' | sort -u; }

# build <count|use> <file>
build() {
  case $target in
    *-musl)
      # an empty folder is no profile, and then `count` counts
      docker buildx build --progress plain --target build-output --build-context "profile=$dir/profile" \
        --build-arg "COUNT=${1/use/}" --output "type=local,dest=$dir/out" . 2>&1 |
        tee "$dir/$1.log" | grep -vE 'Running|Compiling|Fresh'
      cp "$dir"/out/*/nginr "$2"
      ;;
    *)
      local flags="-Cprofile-use=$dir/profile/nginr.profdata"
      [ "$1" = use ] || flags="-Cprofile-generate=$dir/counts"
      RUSTFLAGS=$flags cargo build -v --release --locked --target "$target" 2>&1 |
        tee "$dir/$1.log" | grep -vE 'Running|Compiling|Fresh'
      cp "target/$target/release/nginr" "$2"
      ;;
  esac
}

build count "$dir/nginr"
LLVM_PROFILE_FILE="$dir/counts/%p-%m.profraw" NGINR_LOAD="$dir/nginr" NGINR_LOAD_TIMES=200 \
  cargo test --locked --test load -- --nocapture
host=$(rustc -vV | sed -n 's/^host: //p')
"$(rustc --print sysroot)/lib/rustlib/$host/bin/llvm-profdata" merge \
  -o "$dir/profile/nginr.profdata" "$dir"/counts/*.profraw
build use "$dir/fast"

if [ -z "$(names "$dir/use.log")" ] || [ "$(names "$dir/count.log")" != "$(names "$dir/use.log")" ]; then
  echo "the two builds have different names, so nothing of what was counted is used" >&2
  exit 1
fi
cp "$dir/fast" "$file"
