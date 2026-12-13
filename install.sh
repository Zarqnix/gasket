#!/bin/sh
# Gasket installer — Copyright 2026 Zarqnix Private Limited
# SPDX-License-Identifier: Apache-2.0
#
#   curl -fsSL https://zarqnix.com/gasket/install.sh | sh
#
# Downloads the Gasket binary for this system (universal macOS, or Linux
# x86_64 / arm64) from the Zarqnix/gasket GitHub release, checks its SHA-256,
# and installs it. No sudo unless you choose a system dir.
#
# Environment:
#   GASKET_VERSION       release tag to install (default: latest), e.g. v0.1.1
#   GASKET_INSTALL_DIR   where to put the binary (default: /usr/local/bin if
#                        writable, otherwise ~/.local/bin)

set -eu

REPO="Zarqnix/gasket"
VERSION="${GASKET_VERSION:-latest}"

say() { printf 'gasket-install: %s\n' "$1"; }
die() { printf 'gasket-install: error: %s\n' "$1" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || die "curl is required."
case "$(uname -s)" in
    Darwin)
        ASSET="gasket-macos-universal.tar.gz"
        [ -x /usr/bin/sandbox-exec ] || die "/usr/bin/sandbox-exec not found; Gasket needs macOS Seatbelt."
        ;;
    Linux)
        case "$(uname -m)" in
            x86_64 | amd64) ASSET="gasket-linux-x86_64.tar.gz" ;;
            aarch64 | arm64) ASSET="gasket-linux-aarch64.tar.gz" ;;
            *) die "no Gasket build for $(uname -m) Linux." ;;
        esac
        ;;
    *) die "Gasket supports macOS and Linux. On Windows, use WSL2." ;;
esac
if command -v shasum >/dev/null 2>&1; then
    sha256() { shasum -a 256 "$1" | awk '{print $1}'; }
elif command -v sha256sum >/dev/null 2>&1; then
    sha256() { sha256sum "$1" | awk '{print $1}'; }
else
    die "shasum or sha256sum is required."
fi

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
ACTUAL=$(sha256 "$TMP/$ASSET")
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
if [ "$(uname -s)" = Linux ] && [ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null)" = 1 ]; then
    say "this system restricts user namespaces (Ubuntu 23.10+). Install Gasket's AppArmor profile:"
    say "  https://github.com/$REPO#linux"
fi
say "next steps: https://github.com/$REPO#quickstart"
