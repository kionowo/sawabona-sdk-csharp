#!/usr/bin/env bash
# Build smoke/consumer against a packed Sawabona.Sdk and run it, the way a
# customer's app consumes the package: restored from a feed (here the directory
# holding the .nupkg, plus nuget.org for BouncyCastle), no RuntimeIdentifier,
# no library path set. Runs on Linux, macOS and Windows (Git Bash).
#
# Usage: scripts/consumer-smoke.sh <directory holding Sawabona.Sdk.<version>.nupkg> [version]
set -euo pipefail

# Git Bash on Windows: take C:\... paths too.
unixpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -u "$1"; else printf '%s\n' "$1"; fi; }

feed="$(cd "$(unixpath "${1:?usage: $0 <nupkg directory> [version]}")" && pwd)"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
version="${2:-$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' "$root/src/Sawabona/Sawabona.csproj" | head -1)}"

[ -f "$feed/Sawabona.Sdk.$version.nupkg" ] || {
  echo "error: no Sawabona.Sdk.$version.nupkg in $feed" >&2; exit 1; }

# A fresh project directory and a private packages folder: no obj/ left over,
# and no Sawabona.Sdk from an earlier pack in the user's global cache.
work="$(mktemp -d "$(unixpath "${RUNNER_TEMP:-${TMPDIR:-/tmp}}")/sawabona-consumer.XXXXXX")"
trap 'rm -rf "$work" || true' EXIT
cp "$root/smoke/consumer/Consumer.csproj" "$root/smoke/consumer/Program.cs" "$work/"

unset LD_LIBRARY_PATH DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH || true
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1

cd "$work"
# The feeds go through a nuget.config, not --source: Git Bash rewrites an
# argument like https://api.nuget.org/... into a Windows path.
feed_native=$feed
if command -v cygpath >/dev/null 2>&1; then feed_native=$(cygpath -w "$feed"); fi
cat > "$work/nuget.config" <<NUGETCONFIG
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="local" value="$feed_native" />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
</configuration>
NUGETCONFIG
dotnet restore Consumer.csproj -p:SawabonaSdkVersion="$version" \
  --packages "$work/packages" --configfile "$work/nuget.config"
dotnet build Consumer.csproj -c Release --no-restore -p:SawabonaSdkVersion="$version" -o "$work/out"

# The portable build copies every runtime's kernel; the host picks one.
for f in linux-x64/native/libsawabona_proof_ffi.so linux-arm64/native/libsawabona_proof_ffi.so \
         osx-x64/native/libsawabona_proof_ffi.dylib osx-arm64/native/libsawabona_proof_ffi.dylib \
         win-x64/native/sawabona_proof_ffi.dll; do
  [ -f "$work/out/runtimes/$f" ] || { echo "error: runtimes/$f is not in the build output" >&2; exit 1; }
done

dotnet "$work/out/Consumer.dll"
