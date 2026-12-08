#!/usr/bin/env sh
set -eu

INSTALL_DIR="${AGENTGUARD_INSTALL_DIR:-$HOME/.local/bin}"
REPO="${AGENTGUARD_REPO:-akshatrawat095/AgentGuard}"
SCRIPT_DIR=""
if [ -n "${0:-}" ] && [ -f "$0" ]; then
  SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
fi
SOURCE_DIR="${1:-}"
if [ -z "$SOURCE_DIR" ] && [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/../target/release/agentguard" ]; then
  SOURCE_DIR="$SCRIPT_DIR/../target/release"
fi

mkdir -p "$INSTALL_DIR"

if [ -n "$SOURCE_DIR" ]; then
  cp "$SOURCE_DIR/agentguard" "$INSTALL_DIR/agentguard"
  chmod +x "$INSTALL_DIR/agentguard"
  if [ -f "$SOURCE_DIR/agentguard-ui" ]; then
    cp "$SOURCE_DIR/agentguard-ui" "$INSTALL_DIR/agentguard-ui"
    chmod +x "$INSTALL_DIR/agentguard-ui"
  fi
elif [ -n "$REPO" ]; then
  OS=$(uname -s)
  ARCH=$(uname -m)
  case "$OS-$ARCH" in
    Darwin-arm64|Darwin-aarch64) ASSET="agentguard-macos-aarch64.tar.gz" ;;
    Linux-x86_64) ASSET="agentguard-linux-x86_64.tar.gz" ;;
    *) echo "Unsupported prebuilt target: $OS-$ARCH (build from source with cargo)." >&2; exit 1 ;;
  esac
  URL="https://github.com/$REPO/releases/latest/download/$ASSET"
  TMP_TGZ=$(mktemp)
  echo "Downloading $URL ..."
  curl -fsSL "$URL" -o "$TMP_TGZ"
  tar -xzf "$TMP_TGZ" -C "$INSTALL_DIR"
  rm -f "$TMP_TGZ"
  chmod +x "$INSTALL_DIR/agentguard"
  [ -f "$INSTALL_DIR/agentguard-ui" ] && chmod +x "$INSTALL_DIR/agentguard-ui"
else
  echo "No local release found; pass a binary directory or set AGENTGUARD_REPO=<owner/repo>." >&2
  exit 1
fi

echo "Installed binaries into $INSTALL_DIR"
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) echo "Add $INSTALL_DIR to your PATH (e.g. export PATH=\"$INSTALL_DIR:\$PATH\")" ;;
esac
