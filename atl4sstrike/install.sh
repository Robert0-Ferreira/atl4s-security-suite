#!/usr/bin/env bash
# Instalador do ATL4SSTRIKE — consistente com os demais módulos da suíte ATL4S.
# Instala em /opt/atl4sstrike e cria o link /usr/local/bin/atl4sstrike.
set -euo pipefail

PREFIX="${ATL4SSTRIKE_PREFIX:-/opt/atl4sstrike}"
BIN="${ATL4SSTRIKE_BIN:-/usr/local/bin/atl4sstrike}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

ORANGE='\033[38;5;208m'; MAGENTA='\033[38;5;198m'; RESET='\033[0m'
echo -e "${ORANGE}ATL4S${MAGENTA}STRIKE${RESET} — instalador"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Execute como root (sudo ./install.sh) para escrever em ${PREFIX} e ${BIN}." >&2
  exit 1
fi

command -v python3 >/dev/null 2>&1 || { echo "python3 não encontrado." >&2; exit 1; }
PYVER="$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')"
echo "  python3 ${PYVER} OK"

echo "  instalando em ${PREFIX}"
mkdir -p "${PREFIX}"
cp -R "${SRC_DIR}/atl4sstrike" "${PREFIX}/"
cp "${SRC_DIR}/README.md" "${SRC_DIR}/MANUAL.md" "${SRC_DIR}/ENGINES.md" \
   "${SRC_DIR}/ROADMAP.md" "${SRC_DIR}/CHANGELOG.md" "${PREFIX}/" 2>/dev/null || true

cat > "${BIN}" <<EOF
#!/usr/bin/env bash
exec python3 -m atl4sstrike "\$@"
EOF
# garante que o pacote seja encontrado
sed -i "2i export PYTHONPATH=\"${PREFIX}:\${PYTHONPATH:-}\"" "${BIN}"
chmod +x "${BIN}"

echo -e "  link criado: ${BIN}"
echo -e "${ORANGE}OK${RESET} — rode: atl4sstrike --version"
echo "  opcionais: sqlmap (SQLi), gitleaks/trufflehog (secret)."
