#!/bin/sh
# Description d'une version : l'anglais de CHANGELOG.md, puis le français de CHANGELOG.fr.md.
# release-notes.sh 0.3.0. Échoue si la section manque ou est vide dans l'un des deux.
# La fenêtre « Version » (app.js, notesIn) coupe au titre « ## Français ».
set -eu
cd "$(dirname "$0")/.."
section() {
  awk -v v="$1" '
    /^## / { on = ($2 == v); next }
    on && (NF || seen) { seen = 1; print }
    END { exit !seen }
  ' "$2" || { echo "$2 : pas de section « ## $1 »" >&2; exit 1; }
}
en=$(section "${1#v}" CHANGELOG.md)
fr=$(section "${1#v}" CHANGELOG.fr.md)
printf '%s\n\n---\n\n## Français\n\n%s\n' "$en" "$fr"
