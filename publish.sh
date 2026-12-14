#!/data/data/com.termux/files/usr/bin/bash
# publish.sh — put this project on your GitHub account.
# One-time login, then a public repo with the commit history and README in place.
#
#   bash publish.sh              # repo name: camterm, public
#   REPO_NAME=brazuka bash publish.sh
#   VISIBILITY=private bash publish.sh
set -euo pipefail

REPO_NAME="${REPO_NAME:-camterm}"
VISIBILITY="${VISIBILITY:-public}"
DESC="insecam.org listing harvester for Termux — pick a country, get a paste-ready ip:port list"

cd "$(dirname "$0")"

if ! command -v gh >/dev/null 2>&1; then
    echo "[*] installing gh"
    pkg install -y gh
fi

if ! gh auth status >/dev/null 2>&1; then
    echo
    echo "[*] login required — gh prints a one-time code, open the link it shows"
    echo
    gh auth login --hostname github.com --git-protocol https --web
fi

LOGIN="$(gh api user -q .login)"
ACCOUNT_ID="$(gh api user -q .id)"
echo "[*] authenticated as $LOGIN"

git config user.name "$LOGIN"
git config user.email "${ACCOUNT_ID}+${LOGIN}@users.noreply.github.com"

[ -d .git ] || git init -b main

git add -A
if git rev-parse HEAD >/dev/null 2>&1; then
    git commit -m "camterm: parser rewrite, plain list mode, BRAZUKA banner" --allow-empty
else
    git commit -m "camterm 1.1.0 — insecam harvester for Termux"
fi

if gh repo view "$LOGIN/$REPO_NAME" >/dev/null 2>&1; then
    echo "[*] repo exists, pushing to it"
    git remote remove origin 2>/dev/null || true
    git remote add origin "https://github.com/$LOGIN/$REPO_NAME.git"
    git push -u origin main
else
    gh repo create "$REPO_NAME" "--$VISIBILITY" --description "$DESC" \
        --source=. --remote=origin --push
fi

echo
echo "[+] https://github.com/$LOGIN/$REPO_NAME"
