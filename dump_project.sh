#!/usr/bin/env bash
# Recorre carpetas e imprime contenido de archivos de texto (opcional: binarios)
# Uso:
#   ./dump_project.sh [RAIZ]
# Vars/flags:
#   INCLUDE_BIN=1        -> imprime binarios (hexdump -C, limitado)
#   MAX_BYTES=200000     -> truncado por tamaño en bytes (por archivo)
#   -a / --all           -> incluye binarios (equivale a INCLUDE_BIN=1)
#   -m N / --max-bytes N -> cambia MAX_BYTES
#   -h / --help          -> ayuda

tree -I ".git"

set -euo pipefail

ROOT="."
INCLUDE_BIN="${INCLUDE_BIN:-0}"
MAX_BYTES="${MAX_BYTES:-200000}"

# Parseo simple de flags
while [[ $# -gt 0 ]]; do
  case "$1" in
    -a|--all) INCLUDE_BIN=1; shift ;;
    -m|--max-bytes) MAX_BYTES="${2:?}"; shift 2 ;;
    -h|--help)
      grep -E '^# (Uso|Vars/flags):|^#   ' "$0" | sed 's/^# //'
      exit 0
      ;;
    *) ROOT="$1"; shift ;;
  esac
done

if ! command -v file >/dev/null 2>&1; then
  echo "ERROR: falta el comando 'file'. Instalalo (ej: dnf install file / apt install file)." >&2
  exit 1
fi

# Directorios a excluir (añadí o quitá si querés)
EXCLUDE_DIRS=( ".git" "target" "node_modules" ".idea" ".vscode" ".venv" "build" "dist" "out" )

# Construye expresión de prune para find
PRUNE_EXPR=()
for d in "${EXCLUDE_DIRS[@]}"; do
  PRUNE_EXPR+=( -path "$ROOT/$d" -prune -o )
done

# Función para imprimir separadores bonitos
sep() {
  local char="$1"; local count="$2"
  printf '%*s\n' "$count" '' | tr ' ' "$char"
}

# Recorre archivos
find "$ROOT" "${PRUNE_EXPR[@]}" -type f -print | while IFS= read -r f; do
  # Detecta mime y si es binario
  MIME="$(file -b --mime "$f" 2>/dev/null || echo "application/octet-stream; charset=binary")"
  SIZE="$(wc -c <"$f" 2>/dev/null || echo 0)"

  IS_BINARY=0
  # Heurística: si dice charset=binary o no es text/*, lo tratamos como binario
  if printf '%s' "$MIME" | grep -qi 'charset=binary'; then
    IS_BINARY=1
  elif ! printf '%s' "$MIME" | grep -qi '^text/'; then
    # Algunas extensiones (xml, json, yaml) vienen como application/* pero son texto
    case "$f" in
      *.xml|*.xsd|*.wsdl|*.json|*.yml|*.yaml|*.md|*.pom|pom.xml) IS_BINARY=0 ;;
      *) IS_BINARY=1 ;;
    esac
  fi

  sep "=" 80
  echo "FILE: $f"
  echo "SIZE: ${SIZE} bytes"
  echo "MIME: ${MIME}"
  sep "-" 80

  if [[ "$IS_BINARY" -eq 1 && "$INCLUDE_BIN" -ne 1 ]]; then
    echo "[SKIP] Archivo binario (usa INCLUDE_BIN=1 o flag -a para incluirlo)."
    continue
  fi

  # Impresión con límite por bytes
  if [[ "$SIZE" -le "$MAX_BYTES" ]]; then
    if [[ "$IS_BINARY" -eq 1 ]]; then
      # Hexdump completo (archivo pequeño)
      hexdump -C "$f"
    else
      cat "$f"
    fi
  else
    # Truncado
    echo "[INFO] Mostrando los primeros ${MAX_BYTES} bytes de ${SIZE}."
    if [[ "$IS_BINARY" -eq 1 ]]; then
      head -c "$MAX_BYTES" "$f" | hexdump -C
    else
      # Evitar cortar multibyte a mitad de carácter: usamos head por bytes igual,
      # normalmente ok para código fuente.
      head -c "$MAX_BYTES" "$f"
    fi
    echo
    echo "[TRUNCATED] Contenido truncado. Ajustá MAX_BYTES o usa -m N."
  fi

  echo
done
