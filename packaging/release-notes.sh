#!/bin/sh
# Description d'une version, tirée de CHANGELOG.md : release-notes.sh 0.3.0
# Échoue si la section manque ou est vide.
set -eu
cd "$(dirname "$0")/.."
awk -v v="${1#v}" '
  /^## / { on = ($2 == v); next }
  on && (NF || seen) { seen = 1; print }
  END { exit !seen }
' CHANGELOG.md || { echo "CHANGELOG.md : pas de section « ## ${1#v} »" >&2; exit 1; }
