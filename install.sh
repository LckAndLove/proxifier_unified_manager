#!/usr/bin/env bash
# Universal macOS installer for proxifier_unified_manager skill
set -euo pipefail

SKILL_NAME="proxifier_unified_manager"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: ${SKILL_NAME} install.sh is macOS-only; on Windows use the Agent Skills CLI." >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required on macOS." >&2
  exit 1
fi

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

install_to_dir() {
  local base_dir="$1"
  local dest="${base_dir}/${SKILL_NAME}"
  mkdir -p "${dest}/scripts" "${dest}/references"
  if [[ "${SRC_DIR}" != "${dest}" ]]; then
    cp -f "${SRC_DIR}/SKILL.md" "${dest}/SKILL.md"
    cp -f "${SRC_DIR}/scripts/manage_rules.py" "${dest}/scripts/manage_rules.py"
    cp -f "${SRC_DIR}/scripts/windows_profile.py" "${dest}/scripts/windows_profile.py"
    cp -f "${SRC_DIR}"/references/*.md "${dest}/references/"
  fi
  chmod +x "${dest}/scripts/manage_rules.py"
  echo "  [OK] Installed -> ${dest}"
}

echo "=== Installing ${SKILL_NAME} Skill on macOS ==="

INSTALLED_COUNT=0

# 1. Universal Agent Skills root (~/.agents/skills)
mkdir -p "${HOME}/.agents/skills"
install_to_dir "${HOME}/.agents/skills"
INSTALLED_COUNT=$((INSTALLED_COUNT + 1))

# 2. Google Antigravity (~/.gemini/config/skills)
if [[ -d "${HOME}/.gemini" ]]; then
  install_to_dir "${HOME}/.gemini/config/skills"
  INSTALLED_COUNT=$((INSTALLED_COUNT + 1))
fi

# 3. Claude Code (~/.claude/skills)
if [[ -d "${HOME}/.claude" ]]; then
  install_to_dir "${HOME}/.claude/skills"
  INSTALLED_COUNT=$((INSTALLED_COUNT + 1))
fi

# 4. OpenAI Codex (~/.codex/skills)
if [[ -d "${HOME}/.codex" ]]; then
  install_to_dir "${HOME}/.codex/skills"
  INSTALLED_COUNT=$((INSTALLED_COUNT + 1))
fi

# 5. Cursor (~/.cursor/skills)
if [[ -d "${HOME}/.cursor" ]]; then
  install_to_dir "${HOME}/.cursor/skills"
  INSTALLED_COUNT=$((INSTALLED_COUNT + 1))
fi

echo ""
echo "Installed into ${INSTALLED_COUNT} agent skill location(s)."
echo ""

python3 "${HOME}/.agents/skills/${SKILL_NAME}/scripts/manage_rules.py" --check-lan || true
