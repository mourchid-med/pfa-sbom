#!/usr/bin/env bash
# Ajoute le paquet source (purl "upstream=") dans les proprietes lues par Trivy.
# Usage : adapter-trivy.sh <sbom-syft.json> <sbom-adapte.json>
set -euo pipefail
jq '.components |= map(
  if ((.purl // "") | test("upstream=")) then
    ((.purl | capture("upstream=(?<u>[^&]+)").u | gsub("%40";"@") | gsub("%2B";"+")) | split("@")) as $s
    | .properties = ((.properties // []) + [{name:"aquasecurity:trivy:SrcName", value:$s[0]}, {name:"aquasecurity:trivy:SrcVersion", value:($s[1] // .version)}])
  else . end)' "$1" > "$2"
