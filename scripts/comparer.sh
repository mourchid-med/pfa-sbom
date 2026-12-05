#!/usr/bin/env bash
# Compare les CVE de Grype (normalisees) et de Trivy pour chaque cible.
# Sortie : data/rapport/comparaison.tsv
set -euo pipefail
out=data/rapport/comparaison.tsv
printf "cible\tcommunes\tgrype_seul\ttrivy_seul\taccord_pct\n" > "$out"
for d in data/propre data/conteneurs/*; do
  g=$(mktemp); t=$(mktemp)
  cut -f4 "$d/grype-norm.tsv" | sort -u > "$g"
  cut -f4 "$d/trivy.tsv" | sort -u > "$t"
  c=$(comm -12 "$g" "$t" | wc -l); go=$(comm -23 "$g" "$t" | wc -l); to=$(comm -13 "$g" "$t" | wc -l)
  printf "%s\t%s\t%s\t%s\t%s\n" "$(basename "$d")" "$c" "$go" "$to" "$(( 100 * c / (c + go + to) ))" >> "$out"
  rm "$g" "$t"
done
cat "$out"
