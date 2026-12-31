#!/usr/bin/env bash
# Install Seamless Modular Hub (SMH) client + manager from GitHub Releases.
set -euo pipefail

REPO="${SMH_REPO:-Belboy47/seamless-modular-hub}"
VERSION="${1:-}"
INSTALL_DIR="${SMH_INSTALL_DIR:-$HOME/.local/share/smh}"
BIN_LINK_DIR="$HOME/.local/bin"

command -v curl >/dev/null || { echo "curl is required"; exit 1; }
command -v tar >/dev/null || { echo "tar is required"; exit 1; }

if [ -n "$VERSION" ]; then
  API_URL="https://api.github.com/repos/$REPO/releases/tags/$VERSION"
else
  API_URL="https://api.github.com/repos/$REPO/releases?per_page=10"
fi

echo "[*] Checking GitHub releases ($REPO)..."
JSON="$(curl -fsSL -H 'User-Agent: smh-installer' "$API_URL")"
ASSET_URL="$(printf '%s' "$JSON" | grep -oE 'https://github\.com/[^"]+smh-client-linux-x86_64[^"]+\.tar\.gz' | head -n1)"
if [ -z "$ASSET_URL" ]; then
  echo "[X] No Linux client archive found in releases for $REPO."
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

ARCHIVE="$TMP_DIR/smh-client.tar.gz"
echo "[*] Downloading $ASSET_URL..."
curl -fsSL -H 'User-Agent: smh-installer' "$ASSET_URL" -o "$ARCHIVE"

mkdir -p "$TMP_DIR/extract" "$INSTALL_DIR" "$BIN_LINK_DIR"
tar -xzf "$ARCHIVE" -C "$TMP_DIR/extract"

SRC="$TMP_DIR/extract"
if [ ! -d "$SRC/bin" ]; then
  FIRST_DIR="$(find "$SRC" -mindepth 1 -maxdepth 1 -type d | head -n1)"
  [ -n "$FIRST_DIR" ] && [ -d "$FIRST_DIR/bin" ] && SRC="$FIRST_DIR"
fi

cp -rf "$SRC/." "$INSTALL_DIR/"
[ -f "$INSTALL_DIR/bin/smh" ] && ln -sf "$INSTALL_DIR/bin/smh" "$BIN_LINK_DIR/smh"
[ -f "$INSTALL_DIR/bin/smh-client" ] && ln -sf "$INSTALL_DIR/bin/smh-client" "$BIN_LINK_DIR/smh-client"

echo "[OK] Installed SMH to $INSTALL_DIR"
echo "     Run:  smh"
