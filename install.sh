#!/data/data/com.termux/files/usr/bin/bash
# camterm installer — Termux only. No pip, no build tools, stdlib python.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
DEST="$PREFIX/share/camterm"

if ! command -v python >/dev/null 2>&1; then
    echo "[*] installing python"
    pkg install -y python
fi

mkdir -p "$DEST"
cp "$HERE/camterm.py" "$DEST/camterm.py"

cat > "$PREFIX/bin/camterm" <<EOF
#!/data/data/com.termux/files/usr/bin/bash
PY="$PREFIX/bin/python"
[ -x "\$PY" ] || PY="\$(command -v python3 || command -v python)"
exec "\$PY" "$DEST/camterm.py" "\$@"
EOF
chmod +x "$PREFIX/bin/camterm"

echo "[+] camterm installed"
echo "    run: camterm --list-countries"
