#!/bin/sh
# Stages the npm package @shashimalcse/agentkey in dist/npm from the release archives that
# scripts/dist.sh built, and packs it into dist/shashimalcse-agentkey-<version>.tgz. The package
# holds the same programs as the archives, one folder per platform (dist/<os>-<arch>/), and
# npm/bin/agentkey.js runs the one for the platform it's on.
#
#   scripts/dist.sh && scripts/npm.sh
set -eu

cd "$(dirname "$0")/.."
VERSION=$(sed -n 's/^const Version = "\(.*\)"$/\1/p' internal/server/server.go)
[ -n "$VERSION" ] || { echo "npm: no Version in internal/server/server.go" >&2; exit 1; }
command -v npm >/dev/null || { echo "npm: npm is not installed" >&2; exit 1; }

stage=dist/npm
rm -rf "$stage" dist/shashimalcse-agentkey-*.tgz
mkdir -p "$stage"
cp -R npm/bin npm/package.json npm/README.md LICENSE "$stage/"
(cd "$stage" && npm pkg set version="$VERSION" && npm pkg delete scripts)

found=
for archive in dist/agentkey_"$VERSION"_*.tar.gz; do
	[ -f "$archive" ] || continue
	name=$(basename "$archive" .tar.gz)
	platform=${name#agentkey_"$VERSION"_} # darwin_arm64
	dir=$stage/dist/${platform%_*}-${platform#*_}
	mkdir -p "$dir"
	tar -xzf "$archive" -C "$dir"
	mv "$dir/$name"/agentkey* "$dir/"
	rm -rf "${dir:?}/$name"
	chmod 0755 "$dir"/agentkey*
	found=1
done
[ -n "$found" ] || { echo "npm: no archives for $VERSION in dist/; run scripts/dist.sh first" >&2; exit 1; }

npm pack --pack-destination dist "./$stage" >/dev/null
echo "npm: @shashimalcse/agentkey $VERSION"
(cd "$stage" && find dist -type f | sort)
ls dist/shashimalcse-agentkey-"$VERSION".tgz
