#!/usr/bin/env bash
# analyser.sh : pipeline de la Partie 2.
# SBOM (Partie 1) -> Grype + Trivy -> EPSS + KEV -> rapports JSON (data/rapport/).
set -euo pipefail
cd "$(dirname "$0")/.."
SEUIL_EPSS=0.1
mkdir -p data/intel data/rapport

echo "[1/5] Renseignement : KEV (CISA) + EPSS (FIRST)"
curl -sSfL -o data/intel/kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
curl -sSfL -o data/intel/epss.csv.gz https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
jq -r '.vulnerabilities[].cveID' data/intel/kev.json | sort -u > data/intel/kev.txt
gzip -dc data/intel/epss.csv.gz | awk '/^CVE-/' > data/intel/epss.csv

echo "[2/5] Mise a jour de la base Grype"
grype db update

echo "[3/5] Analyse des cibles"
for d in data/propre data/conteneurs/*; do
  nom=$(basename "$d"); echo "  - $nom"
  # Grype
  grype -q sbom:"$d/sbom-cdx.json" -o json > "$d/grype-brut.json"
  jq -r '(.distro | "#distro\t\(.name)\t\(.version)"), (.matches[] | [.artifact.name, .artifact.version, .artifact.type, .vulnerability.id, .vulnerability.severity, .vulnerability.fix.state, ((.vulnerability.fix.versions // []) | join(","))] | @tsv)' "$d/grype-brut.json" > "$d/grype.tsv"
  jq -r '.matches[] | select(.vulnerability.id | startswith("CVE") | not) | [.vulnerability.id, ([.relatedVulnerabilities[]?.id | select(startswith("CVE"))] | first // "")] | @tsv' "$d/grype-brut.json" | sort -u > "$d/grype-alias.tsv"
  awk -F'\t' -v OFS='\t' 'FILENAME==ARGV[1]{if($2!="")m[$1]=$2;next} /^#/{next} {if($4 in m)$4=m[$4]; print}' "$d/grype-alias.tsv" "$d/grype.tsv" > "$d/grype-norm.tsv"
  # rapport.json (format du contrat, identifiants d'origine)
  awk '!/^#/' "$d/grype.tsv" | jq -R -s -c --arg cible "$nom" '[split("\n")[] | select(length>0) | split("\t") | {cible:$cible, paquet:.[0], version:.[1], cve:.[3], gravite:.[4], corrige_en:.[6]}]' > "$d/rapport.json"
  # Trivy (avec adaptateur)
  scripts/adapter-trivy.sh "$d/sbom-cdx.json" "$d/sbom-cdx-trivy.json"
  trivy sbom -q --format json --output "$d/trivy-brut.json" "$d/sbom-cdx-trivy.json"
  jq -r '.Results[]? | .Type as $t | .Vulnerabilities[]? | [.PkgName, .InstalledVersion, $t, .VulnerabilityID, .Severity, .Status, (.FixedVersion // "")] | @tsv' "$d/trivy-brut.json" > "$d/trivy.tsv"
  # Priorisation EPSS + KEV
  awk -F'\t' -v OFS='\t' -v s="$SEUIL_EPSS" '
    FILENAME==ARGV[1]{kev[$1]=1; next}
    FILENAME==ARGV[2]{split($0,a,","); e[a[1]]=a[2]; p[a[1]]=a[3]; next}
    {id=$4; ep=(id in e)?e[id]:""; pc=(id in p)?p[id]:""; k=(id in kev)?"oui":"non";
     if(k=="oui") pr="P1"; else if(ep!="" && ep+0>=s+0) pr="P2"; else if($5=="Critical"||$5=="High") pr="P3"; else pr="P4";
     print $1,$2,id,$5,$7,ep,pc,k,pr}' data/intel/kev.txt data/intel/epss.csv "$d/grype-norm.tsv" > "$d/priorise.tsv"
  jq -R -s -c --arg cible "$nom" '[split("\n")[] | select(length>0) | split("\t") | {cible:$cible, paquet:.[0], version:.[1], cve:.[2], gravite:.[3], corrige_en:.[4], epss:(if .[5]=="" then null else (.[5]|tonumber) end), percentile:(if .[6]=="" then null else (.[6]|tonumber) end), kev:(.[7]=="oui"), priorite:.[8]}]' "$d/priorise.tsv" > "$d/rapport-priorise.json"
done

echo "[4/5] Centralisation"
jq -s -c 'add' data/propre/rapport.json data/conteneurs/*/rapport.json > data/rapport/rapport-global.json
jq -s -c 'add' data/propre/rapport-priorise.json data/conteneurs/*/rapport-priorise.json > data/rapport/rapport-priorise.json
scripts/comparer.sh > /dev/null

echo "[5/5] Meta-donnees (reproductibilite)"
EPSS_L=$(gzip -dc data/intel/epss.csv.gz | head -1 || true)
jq -n \
  --arg date "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg grype "$(grype --version | awk '{print $2}')" \
  --arg grype_db "$(grype db status | awk '/Built/{print $2}')" \
  --arg trivy "$(trivy --version | awk '/^Version/{print $2; exit}')" \
  --arg trivy_db "$(trivy --version | awk '/UpdatedAt/{print $2"T"$3; exit}')" \
  --arg kev "$(jq -r .catalogVersion data/intel/kev.json)" \
  --arg epss "$EPSS_L" \
  --argjson seuil "$SEUIL_EPSS" \
  '{date_analyse:$date, grype:$grype, grype_db:$grype_db, trivy:$trivy, trivy_db:$trivy_db, kev_catalogue:$kev, epss:$epss, seuil_epss_p2:$seuil}' \
  > data/rapport/meta.json
cat data/rapport/meta.json
echo "Termine."
