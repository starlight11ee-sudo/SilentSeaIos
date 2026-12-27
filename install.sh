#!/bin/sh
set -eu

BASE_URL="https://github.com/starlight11ee-sudo/SilentSeaIos/archive/refs/heads/main.zip"
INSTALL_DIR="$HOME/Documents/SilentSeaIos"
ZIP_FILE="$HOME/Documents/SilentSeaIos-main.zip"

if command -v curl >/dev/null 2>&1; then
  curl -fL "$BASE_URL" -o "$ZIP_FILE"
else
  echo "curl nahi mila. a-Shell app mein curl command available hona chahiye."
  exit 1
fi

mkdir -p "$HOME/Documents"
if command -v unzip >/dev/null 2>&1; then
  rm -rf "$INSTALL_DIR"
  unzip -qo "$ZIP_FILE" -d "$HOME/Documents"
  mv "$HOME/Documents/SilentSeaIos-main" "$INSTALL_DIR"
else
  echo "unzip nahi mila."
  rm -f "$ZIP_FILE"
  exit 1
fi

rm -f "$ZIP_FILE"
chmod +x "$INSTALL_DIR/silentsea.py"
mkdir -p "$HOME/Documents/bin"
cat > "$HOME/Documents/bin/silentsea" <<'EOF'
#!/bin/sh
exec python3 "$HOME/Documents/SilentSeaIos/silentsea.py" "$@"
EOF
chmod +x "$HOME/Documents/bin/silentsea"

cd "$INSTALL_DIR"
echo "SilentSea install ho gayi: $INSTALL_DIR"
echo "Ab chalao:"
echo "  cd ~/Documents/SilentSeaIos"
echo "  python3 silentsea.py"
echo "  ya"
echo "  silentsea"
