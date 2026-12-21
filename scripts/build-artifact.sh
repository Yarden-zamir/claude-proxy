#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
  echo "usage: build-artifact.sh <darwin-arm64|linux-amd64|linux-arm64|windows-amd64> <new-output-dir>" >&2
  exit 2
fi

# Update the checksum file in third_party/cliproxyapi together with this version.
cliproxy_version=8.1.35
target=$1
output=$2
case "$target" in
  darwin-arm64) go_os=darwin; go_arch=arm64; upstream_os=darwin; upstream_arch=aarch64; suffix=; ext=tar.gz ;;
  linux-amd64) go_os=linux; go_arch=amd64; upstream_os=linux; upstream_arch=amd64; suffix=; ext=tar.gz ;;
  linux-arm64) go_os=linux; go_arch=arm64; upstream_os=linux; upstream_arch=aarch64; suffix=; ext=tar.gz ;;
  windows-amd64) go_os=windows; go_arch=amd64; upstream_os=windows; upstream_arch=amd64; suffix=.exe; ext=zip ;;
  *) echo "unsupported artifact target: $target" >&2; exit 2 ;;
esac

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
archive="CLIProxyAPI_${cliproxy_version}_${upstream_os}_${upstream_arch}.${ext}"
checksums="$repo_dir/third_party/cliproxyapi/checksums-v${cliproxy_version}.txt"
expected=$(awk -v file="$archive" '$2 == file { print $1 }' "$checksums")
if [ "${#expected}" -ne 64 ]; then
  echo "the pinned checksum is missing or duplicated for $archive" >&2
  exit 1
fi
parent=$(dirname -- "$output")
name=$(basename -- "$output")
case "$name" in
  ''|.|..) echo "output must name a new directory" >&2; exit 2 ;;
esac
mkdir -p -- "$parent"
parent=$(CDPATH= cd -- "$parent" && pwd)
output="$parent/$name"
if [ -e "$output" ] || [ -L "$output" ]; then
  echo "output already exists: $output" >&2
  exit 1
fi
stage=$(mktemp -d "$parent/.claude-proxy-artifact.XXXXXX")
cleanup() { rm -rf -- "$stage"; }
trap cleanup EXIT HUP INT TERM

if [ -n "${CLIPROXY_ARCHIVE_DIR:-}" ] && [ -f "$CLIPROXY_ARCHIVE_DIR/$archive" ]; then
  cp -- "$CLIPROXY_ARCHIVE_DIR/$archive" "$stage/$archive"
else
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 300 --max-filesize 134217728 \
    "https://github.com/router-for-me/CLIProxyAPI/releases/download/v${cliproxy_version}/$archive" \
    --output "$stage/$archive"
fi
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$stage/$archive" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
  actual=$(shasum -a 256 "$stage/$archive" | awk '{print $1}')
else
  echo "sha256sum or shasum is required" >&2
  exit 1
fi
if [ "$actual" != "$expected" ]; then
  echo "the upstream archive checksum does not match the pinned release" >&2
  exit 1
fi

mkdir "$stage/bin"
if [ "$ext" = zip ]; then
  [ "$(unzip -Z1 "$stage/$archive" | grep -cx 'cli-proxy-api.exe')" = 1 ]
  unzip -p "$stage/$archive" cli-proxy-api.exe > "$stage/bin/cli-proxy-api.exe"
else
  [ "$(tar -tzf "$stage/$archive" | grep -cx 'cli-proxy-api')" = 1 ]
  tar -xOf "$stage/$archive" cli-proxy-api > "$stage/bin/cli-proxy-api"
fi
test -s "$stage/bin/cli-proxy-api$suffix"
rm "$stage/$archive"
cp "$repo_dir/third_party/cliproxyapi/LICENSE" "$stage/CLIProxyAPI-LICENSE"
cp "$repo_dir/recipe.json" "$stage/recipe.json"
(cd "$repo_dir" && GOOS="$go_os" GOARCH="$go_arch" CGO_ENABLED=0 go build -trimpath -buildvcs=false \
  -o "$stage/bin/proxy-gateway$suffix" ./cmd/proxy-gateway)
chmod 755 "$stage/bin/cli-proxy-api$suffix" "$stage/bin/proxy-gateway$suffix"
mv -- "$stage" "$output"
trap - EXIT HUP INT TERM
echo "built $target in $output"
