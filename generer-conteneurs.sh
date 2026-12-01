#!/bin/bash
set -e
cd ~/pfa-sbom
for img in ubuntu:22.04 nginx:1.18 python:3.8-slim; do
  nom=$(echo "$img" | tr ':/' '--')
  dir=data/conteneurs/$nom
  mkdir -p "$dir"
  syft "registry:$img" -o cyclonedx-json="$dir/sbom-cdx.json"
  n=$(python3 -c "import json;print(len(json.load(open('$dir/sbom-cdx.json'))['components']))")
  cat > "$dir/fiche.json" <<EOF
{ "type": "conteneur", "cible": "$nom", "image": "$img", "date_scan": "$(date +%F)", "outil": "$(syft --version)", "composants": $n }
EOF
  (cd "$dir" && sha256sum sbom-cdx.json > sha256.txt)
  echo "$nom : $n composants"
done
