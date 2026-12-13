#!/bin/sh
# Gasket installer — Copyright 2026 Zarqnix Private Limited
# SPDX-License-Identifier: Apache-2.0
#
#   curl -fsSL https://zarqnix.com/gasket/install.sh | sh
#
# Downloads the universal macOS binary from the Zarqnix/gasket GitHub release,
# checks its SHA-256, and installs it. No sudo unless you choose a system dir.
#
# Environment:
#   GASKET_VERSION       release tag to install (default: latest), e.g. v0.1.1
#   GASKET_INSTALL_DIR   where to put the binary (default: /usr/local/bin if
#                        writable, otherwise ~/.local/bin)

set -eu

REPO="Zarqnix/gasket"
ASSET="gasket-macos-universal.tar.gz"
VERSION="${GASKET_VERSION:-latest}"

say() { printf 'gasket-install: %s\n' "$1"; }
die() { printf 'gasket-install: error: %s\n' "$1" >&2; exit 1; }

[ "$(uname -s)" = "Darwin" ] || die "Gasket v0.1 supports macOS only."
command -v curl >/dev/null 2>&1 || die "curl is required."
command -v shasum >/dev/null 2>&1 || die "shasum is required."
[ -x /usr/bin/sandbox-exec ] || die "/usr/bin/sandbox-exec not found; Gasket needs macOS Seatbelt."

if [ "$VERSION" = "latest" ]; then
    BASE="https://github.com/$REPO/releases/latest/download"
else
    BASE="https://github.com/$REPO/releases/download/$VERSION"
fi

if [ -n "${GASKET_INSTALL_DIR:-}" ]; then
    DEST="$GASKET_INSTALL_DIR"
elif [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
    DEST=/usr/local/bin
else
    DEST="$HOME/.local/bin"
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/gasket-install.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM

say "downloading $ASSET ($VERSION) from github.com/$REPO"
curl -fsSL --connect-timeout 10 --retry 3 --retry-connrefused -o "$TMP/$ASSET" "$BASE/$ASSET" || die "download failed: $BASE/$ASSET"
curl -fsSL --connect-timeout 10 --retry 3 --retry-connrefused -o "$TMP/$ASSET.sha256" "$BASE/$ASSET.sha256" || die "download failed: $BASE/$ASSET.sha256"

say "verifying SHA-256"
EXPECTED=$(awk '{print $1}' "$TMP/$ASSET.sha256")
ACTUAL=$(shasum -a 256 "$TMP/$ASSET" | awk '{print $1}')
[ -n "$EXPECTED" ] && [ "$EXPECTED" = "$ACTUAL" ] || die "checksum mismatch (expected $EXPECTED, got $ACTUAL)"

tar -xzf "$TMP/$ASSET" -C "$TMP" || die "cannot unpack $ASSET"
[ -f "$TMP/gasket" ] || die "archive does not contain the gasket binary"

mkdir -p "$DEST" || die "cannot create $DEST"
install -m 0755 "$TMP/gasket" "$DEST/gasket" || die "cannot install to $DEST (set GASKET_INSTALL_DIR)"
say "installed $("$DEST/gasket" --version) to $DEST/gasket"

case ":$PATH:" in
    *":$DEST:"*) ;;
    *) say "add $DEST to your PATH, e.g.: echo 'export PATH=\"$DEST:\$PATH\"' >> ~/.zshrc" ;;
esac
say "next steps: https://github.com/$REPO#quickstart"
