#!/usr/bin/env bash
# relance.sh : lanceur de analyser.sh pour cron (PATH, verrou, journaux).
set -uo pipefail
export PATH=/usr/local/bin:/usr/bin:/bin
LOGDIR="$HOME/pfa-logs"; mkdir -p "$LOGDIR"
LOG="$LOGDIR/analyse-$(date -u +%Y%m%dT%H%M%SZ).log"
cd "$(dirname "$0")/.."
exec 9>/tmp/pfa-analyse.lock
if ! flock -n 9; then
  echo "$(date -u +%FT%TZ) DEJA-EN-COURS" >> "$LOGDIR/relance.log"; exit 0
fi
if scripts/analyser.sh > "$LOG" 2>&1; then statut=OK; else statut=ECHEC; fi
echo "$(date -u +%FT%TZ) $statut $LOG" >> "$LOGDIR/relance.log"
find "$LOGDIR" -name 'analyse-*.log' -mtime +30 -delete
