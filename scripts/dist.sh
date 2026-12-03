#!/bin/sh
# Builds the release archives into dist/: one per platform, each with agentkey (and, on macOS,
# the agentkey-se helper), LICENSE and README.md, plus SHA256SUMS and the Homebrew formula.
#
#   scripts/dist.sh            all platforms; macOS archives need swiftc, so run it on a Mac
#   scripts/dist.sh linux      only the Linux archives
set -eu

cd "$(dirname "$0")/.."
VERSION=$(sed -n 's/^const Version = "\(.*\)"$/\1/p' internal/server/server.go)
[ -n "$VERSION" ] || { echo "dist: no Version in internal/server/server.go" >&2; exit 1; }
MACOS_MIN=13.0 # the oldest macOS the Secure Enclave helper runs on

case "${1:-all}" in
all) PLATFORMS="darwin/arm64 darwin/amd64 linux/amd64 linux/arm64" ;;
linux) PLATFORMS="linux/amd64 linux/arm64" ;;
darwin) PLATFORMS="darwin/arm64 darwin/amd64" ;;
*) echo "usage: scripts/dist.sh [all|linux|darwin]" >&2; exit 2 ;;
esac

rm -rf dist
mkdir -p dist
for p in $PLATFORMS; do
	os=${p%/*} arch=${p#*/}
	name=agentkey_${VERSION}_${os}_${arch}
	dir=dist/$name
	mkdir -p "$dir"
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "$dir/agentkey" ./cmd/agentkey
	if [ "$os" = darwin ]; then
		swiftarch=$arch
		[ "$arch" = amd64 ] && swiftarch=x86_64
		swiftc -O -target "$swiftarch-apple-macos$MACOS_MIN" helpers/se/main.swift -o "$dir/agentkey-se"
	fi
	cp LICENSE README.md "$dir/"
	COPYFILE_DISABLE=1 tar -C dist -czf "dist/$name.tar.gz" "$name"
	rm -rf "$dir"
done

(cd dist && shasum -a 256 ./*.tar.gz | sed 's| \./| |' >SHA256SUMS)
if [ "${1:-all}" = all ]; then
	scripts/formula.sh "$VERSION" dist/SHA256SUMS >dist/agentkey.rb
fi
echo "dist: agentkey $VERSION"
cat dist/SHA256SUMS
