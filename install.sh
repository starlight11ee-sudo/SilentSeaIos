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
rm -rf "$INSTALL_DIR"
python3 - "$ZIP_FILE" "$HOME/Documents" "$INSTALL_DIR" <<'PY'
import os
import shutil
import sys
import zipfile
from pathlib import Path

zip_path = Path(sys.argv[1]).resolve()
extract_root = Path(sys.argv[2]).resolve()
install_dir = Path(sys.argv[3]).resolve()

with zipfile.ZipFile(zip_path) as archive:
    for member in archive.infolist():
        member_path = (extract_root / member.filename).resolve()
        try:
            member_path.relative_to(extract_root)
        except ValueError:
            raise SystemExit("ZIP mein unsafe path mila.")
    archive.extractall(extract_root)

downloaded_dir = extract_root / "SilentSeaIos-main"
if not downloaded_dir.is_dir():
    raise SystemExit("Downloaded ZIP mein SilentSeaIos-main folder nahi mila.")

if install_dir.exists():
    shutil.rmtree(install_dir)
shutil.move(str(downloaded_dir), str(install_dir))
PY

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
