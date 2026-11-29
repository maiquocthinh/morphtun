#!/usr/bin/env sh
set -eu

REPO="${MORPHTUN_REPO:-OWNER/morphtun}"
VERSION="${MORPHTUN_VERSION:-latest}"

if [ "$REPO" = "OWNER/morphtun" ] || [ -z "$REPO" ]; then
  echo "error: set MORPHTUN_REPO=<github-owner>/morphtun (or replace OWNER in install.sh)" >&2
  exit 1
fi

OS="$(uname -s)"
if [ "$OS" != "Linux" ]; then
  echo "error: install.sh only supports Linux (got $OS)" >&2
  exit 1
fi

RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  x86_64|amd64)
    ARCH="amd64"
    ;;
  aarch64|arm64)
    ARCH="arm64"
    ;;
  *)
    echo "error: unsupported Linux architecture: $RAW_ARCH (supported: amd64, arm64)" >&2
    exit 1
    ;;
esac

if [ -n "${MORPHTUN_INSTALL_DIR:-}" ]; then
  INSTALL_DIR="$MORPHTUN_INSTALL_DIR"
elif [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
  INSTALL_DIR="/usr/local/bin"
else
  INSTALL_DIR="${HOME}/.local/bin"
fi

mkdir -p "$INSTALL_DIR"

ASSET="morphtun-linux-${ARCH}"
if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi
DOWNLOAD_URL="${BASE_URL}/${ASSET}"

download() {
  url="$1"
  out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$out"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$out" "$url"
  else
    echo "error: curl or wget is required" >&2
    exit 1
  fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

TMP_BIN="${TMP_DIR}/${ASSET}"
echo "Downloading ${DOWNLOAD_URL}..."
download "$DOWNLOAD_URL" "$TMP_BIN"

if command -v sha256sum >/dev/null 2>&1; then
  TMP_SUMS="${TMP_DIR}/checksums.txt"
  if download "${BASE_URL}/checksums.txt" "$TMP_SUMS" 2>/dev/null; then
    EXPECTED="$(awk -v name="$ASSET" '$2 == name { print $1; exit }' "$TMP_SUMS")"
    if [ -n "$EXPECTED" ]; then
      ACTUAL="$(sha256sum "$TMP_BIN" | awk '{ print $1 }')"
      if [ "$EXPECTED" != "$ACTUAL" ]; then
        echo "error: checksum mismatch for ${ASSET}" >&2
        exit 1
      fi
      echo "Checksum verified (${ACTUAL})."
    fi
  fi
fi

chmod 0755 "$TMP_BIN"
mv "$TMP_BIN" "${INSTALL_DIR}/morphtun"

echo "Installed morphtun to ${INSTALL_DIR}/morphtun"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Note: ${INSTALL_DIR} is not in your PATH."
    echo "Run: export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
