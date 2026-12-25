#!/usr/bin/env bash
# Fetch the proof kernel's prebuilt C ABI for every runtime the NuGet package
# carries, and lay it out where the .csproj packs it from:
#
#   native/runtimes/<rid>/native/<library>
#
# The libraries come from the engine repository's release
# `sawabona-proof-ffi-v<version>` (kionowo/sawabona), never from a local build,
# so the package carries the bytes that release's own smoke test ran.
#
# Two checks before anything is extracted:
#   1. the release's SHA256SUMS is byte-identical to the copy committed here,
#      native/sawabona-proof-ffi-<version>.SHA256SUMS. A release asset replaced
#      after this repository pinned it fails here rather than being packed.
#   2. every archive downloaded matches its line in that file.
# Then each archive's LICENSE must be the Apache License 2.0, like this SDK's,
# and its NOTICE must close this repository's NOTICE: the package
# redistributes the kernel, and the kernel's notice travels with it.
#
# Usage: scripts/fetch-natives.sh [rid ...]   (default: all five)
# Env:   SAWABONA_PROOF_FFI_VERSION (default 0.1.0)
#
# Needs bash, curl, tar and sha256sum (or shasum). Downloads are cached in
# native/.cache and re-verified on every run. Nothing here is committed but the
# SHA256SUMS pin.
set -euo pipefail

version="${SAWABONA_PROOF_FFI_VERSION:-0.1.0}"
repo="kionowo/sawabona"
tag="sawabona-proof-ffi-v${version}"
base="https://github.com/${repo}/releases/download/${tag}"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pin="$root/native/sawabona-proof-ffi-${version}.SHA256SUMS"
cache="$root/native/.cache/$version"
out="$root/native/runtimes"

# rid -> rust target triple, library file name
triple() {
  case "$1" in
    linux-x64)   echo x86_64-unknown-linux-gnu ;;
    linux-arm64) echo aarch64-unknown-linux-gnu ;;
    osx-x64)     echo x86_64-apple-darwin ;;
    osx-arm64)   echo aarch64-apple-darwin ;;
    win-x64)     echo x86_64-pc-windows-msvc ;;
    *) echo "unknown runtime identifier: $1" >&2; return 1 ;;
  esac
}
libname() {
  case "$1" in
    linux-*) echo libsawabona_proof_ffi.so ;;
    osx-*)   echo libsawabona_proof_ffi.dylib ;;
    win-*)   echo sawabona_proof_ffi.dll ;;
  esac
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

fetch() { # url dest
  curl --fail --silent --show-error --location --retry 3 --proto '=https' --tlsv1.2 \
       -o "$2.part" "$1"
  mv "$2.part" "$2"
}

[ -s "$pin" ] || { echo "error: no pinned checksums at $pin" >&2; exit 1; }

rids=("$@")
[ ${#rids[@]} -gt 0 ] || rids=(linux-x64 linux-arm64 osx-x64 osx-arm64 win-x64)

mkdir -p "$cache"

# 1. The release's checksums are the ones pinned here.
fetch "$base/SHA256SUMS" "$cache/SHA256SUMS"
if ! cmp -s "$cache/SHA256SUMS" "$pin"; then
  echo "error: $tag's SHA256SUMS differs from the pinned $pin" >&2
  diff "$pin" "$cache/SHA256SUMS" >&2 || true
  exit 1
fi
echo "SHA256SUMS of $tag matches the pin"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for rid in "${rids[@]}"; do
  t="$(triple "$rid")"
  lib="$(libname "$rid")"
  archive="sawabona-proof-ffi-${version}-${t}.tar.gz"
  expected="$(awk -v f="$archive" '$2 == f || $2 == "*"f { print $1 }' "$pin")"
  [ -n "$expected" ] || { echo "error: $archive is not listed in $pin" >&2; exit 1; }

  # 2. The archive is the one listed (a cached copy is checked again too).
  if [ ! -f "$cache/$archive" ] || [ "$(sha256 "$cache/$archive")" != "$expected" ]; then
    fetch "$base/$archive" "$cache/$archive"
  fi
  actual="$(sha256 "$cache/$archive")"
  if [ "$actual" != "$expected" ]; then
    echo "error: $archive has SHA-256 $actual, SHA256SUMS says $expected" >&2
    exit 1
  fi

  # Extract only the three members needed, into a fresh directory.
  x="$work/$rid"
  mkdir -p "$x"
  tar -xzf "$cache/$archive" -C "$x" --no-same-owner --no-same-permissions \
      "lib/$lib" LICENSE NOTICE
  [ -f "$x/lib/$lib" ] && [ ! -L "$x/lib/$lib" ] || {
    echo "error: $archive has no regular file lib/$lib" >&2; exit 1; }

  # Same licence as this SDK (the two files differ only in the appendix).
  if ! grep -q '^ *Apache License$' "$x/LICENSE" || ! grep -q 'Version 2.0, January 2004' "$x/LICENSE"; then
    echo "error: $archive's LICENSE is not the Apache License 2.0" >&2; exit 1
  fi
  n=$(wc -l < "$x/NOTICE")
  tail -n "$n" "$root/NOTICE" | cmp -s - "$x/NOTICE" || {
    echo "error: NOTICE does not end with the kernel's NOTICE from $archive" >&2; exit 1; }

  mkdir -p "$out/$rid/native"
  rm -f "$out/$rid/native/"*
  cp "$x/lib/$lib" "$out/$rid/native/$lib"
  chmod 0644 "$out/$rid/native/$lib"
  echo "$rid: $lib from $archive ($actual)"
done
