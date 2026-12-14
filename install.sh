#!/usr/bin/env bash
REPO_URL="git+https://github.com/arnavmanjare348-blip/vibeshield.git"
echo "🛡️  Installing vibeshield..."
if command -v uv >/dev/null 2>&1; then
uv tool install --force "$REPO_URL"
elif command -v pipx >/dev/null 2>&1; then
pipx install --force "$REPO_URL"
elif command -v pip3 >/dev/null 2>&1; then
pip3 install --user --upgrade "$REPO_URL"
elif command -v pip >/dev/null 2>&1; then
pip install --user --upgrade "$REPO_URL"
else
echo "❌ Python/pip or uv not found. Install uv first: curl -LsSf https://astral.sh/uv/install.sh | sh"
exit 1
fi
if [ $? -eq 0 ]; then
echo "✅ Installed! Run 'vibeshield scan' inside any project directory."
else
echo "❌ Installation failed. Check your connection or Python 3.12+ setup."
exit 1
fi
