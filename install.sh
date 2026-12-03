#!/bin/sh
# Installs agentkey from a GitHub release:
#
#   curl -fsSL https://raw.githubusercontent.com/shashimalcse/agentkey/main/install.sh | sh
#
# Options (or the environment variable in brackets), after `sh -s --` when piped:
#   --version X.Y.Z   the release to install; default the latest [AGENTKEY_VERSION]
#   --dir DIR         where to put agentkey (and agentkey-se on macOS); default ~/.local/bin
#                     [AGENTKEY_INSTALL_DIR]
#   --uninstall       remove the programs from DIR; identities and keys stay
#
# The archive is checked against the release's SHA256SUMS before anything is installed.
set -eu

REPO=shashimalcse/agentkey
BASE=${AGENTKEY_RELEASES_URL:-https://github.com/$REPO/releases}
VERSION=${AGENTKEY_VERSION:-}
DIR=${AGENTKEY_INSTALL_DIR:-$HOME/.local/bin}
UNINSTALL=

say() { printf '%s\n' "$*"; }
die() { printf 'agentkey install: %s\n' "$*" >&2; exit 1; }
usage() {
	if [ -f "$0" ]; then
		sed -n '2,/^set -eu$/{/^set -eu$/d;s/^# \{0,1\}//;p;}' "$0"
	else
		say "usage: install.sh [--version X.Y.Z] [--dir DIR] [--uninstall]"
	fi
}

while [ $# -gt 0 ]; do
	case $1 in
	--version) [ $# -ge 2 ] || die "--version needs X.Y.Z"; VERSION=$2; shift 2 ;;
	--version=*) VERSION=${1#*=}; shift ;;
	--dir) [ $# -ge 2 ] || die "--dir needs a directory"; DIR=$2; shift 2 ;;
	--dir=*) DIR=${1#*=}; shift ;;
	--uninstall) UNINSTALL=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) die "unknown option $1 (see --help)" ;;
	esac
done
VERSION=${VERSION#v}

if [ -n "$UNINSTALL" ]; then
	data=
	if [ -x "$DIR/agentkey" ]; then
		"$DIR/agentkey" stop || true
		data=$("$DIR/agentkey" status --json 2>/dev/null | sed -n 's/^  "data_dir": "\(.*\)",$/\1/p') || true
	fi
	rm -f "$DIR/agentkey" "$DIR/agentkey-se"
	say "Removed agentkey from $DIR."
	if [ -n "$data" ] && [ -d "$data" ]; then
		say "Your identities and keys are still in $data."
		say "To delete one, run \`agentkey retire ID\` before uninstalling."
	fi
	exit 0
fi

case $(uname -s) in
Darwin) os=darwin ;;
Linux) os=linux ;;
*) die "not supported yet: agentkey runs on macOS and Linux" ;;
esac
case $(uname -m) in
arm64 | aarch64) arch=arm64 ;;
x86_64 | amd64) arch=amd64 ;;
*) die "not supported yet: $(uname -m) (agentkey runs on arm64 and amd64)" ;;
esac

if command -v curl >/dev/null 2>&1; then
	fetch() { curl -fsSL --proto '=https,file' -o "$1" "$2"; }
elif command -v wget >/dev/null 2>&1; then
	fetch() { wget -q -O "$1" "$2"; }
else
	die "needs curl or wget"
fi
if command -v sha256sum >/dev/null 2>&1; then
	sha256() { sha256sum "$1" | awk '{ print $1 }'; }
elif command -v shasum >/dev/null 2>&1; then
	sha256() { shasum -a 256 "$1" | awk '{ print $1 }'; }
else
	die "needs sha256sum or shasum"
fi

if [ -z "$VERSION" ]; then
	command -v curl >/dev/null 2>&1 || die "finding the latest release needs curl; pass --version X.Y.Z"
	tag=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$BASE/latest") || die "cannot reach $BASE/latest"
	VERSION=${tag##*/v}
fi
case $VERSION in
*[!0-9.]* | *..* | .* | *.) die "not a version: $VERSION (want X.Y.Z)" ;;
*.*.*.*) die "not a version: $VERSION (want X.Y.Z)" ;;
*.*.*) ;;
*) die "not a version: $VERSION (want X.Y.Z)" ;;
esac

name=agentkey_${VERSION}_${os}_${arch}
url=$BASE/download/v$VERSION
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading agentkey $VERSION for $os/$arch"
fetch "$tmp/$name.tar.gz" "$url/$name.tar.gz" || die "cannot download $url/$name.tar.gz (is $VERSION a release?)"
fetch "$tmp/SHA256SUMS" "$url/SHA256SUMS" || die "cannot download $url/SHA256SUMS"

want=$(awk -v f="$name.tar.gz" '$2 == f { print $1 }' "$tmp/SHA256SUMS")
[ -n "$want" ] || die "SHA256SUMS has no entry for $name.tar.gz"
got=$(sha256 "$tmp/$name.tar.gz")
if [ "$want" != "$got" ]; then
	die "checksum mismatch for $name.tar.gz; nothing was installed
  expected $want
  got      $got"
fi

tar -C "$tmp" -xzf "$tmp/$name.tar.gz"
mkdir -p "$DIR"
for prog in agentkey agentkey-se; do
	[ -f "$tmp/$name/$prog" ] || continue
	cp "$tmp/$name/$prog" "$DIR/.$prog.new"
	chmod 0755 "$DIR/.$prog.new"
	mv -f "$DIR/.$prog.new" "$DIR/$prog"
done
say "Installed $("$DIR/agentkey" version) in $DIR"

if "$DIR/agentkey" status --json 2>/dev/null | grep -q '^  "running": true'; then
	"$DIR/agentkey" start
fi

case :${PATH}: in
*:"$DIR":*) ;;
*)
	say ""
	say "$DIR is not on your PATH. Add it with:"
	say "  export PATH=\"$DIR:\$PATH\""
	;;
esac

say ""
say "Check where this release was built: gh attestation verify $name.tar.gz --repo $REPO"
