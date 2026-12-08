#!/usr/bin/env bash
# Desinstalador do ATL4SSTRIKE.
set -euo pipefail

PREFIX="${ATL4SSTRIKE_PREFIX:-/opt/atl4sstrike}"
BIN="${ATL4SSTRIKE_BIN:-/usr/local/bin/atl4sstrike}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Execute como root (sudo ./uninstall.sh)." >&2
  exit 1
fi

echo "Removendo ${BIN}"; rm -f "${BIN}"
echo "Removendo ${PREFIX}"; rm -rf "${PREFIX}"
echo "ATL4SSTRIKE desinstalado. (workspaces de projetos NÃO foram tocados.)"
