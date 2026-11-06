#!/system/bin/sh

MODDIR=${0%/*}
STATE=/data/adb/mipush-spoof-next
LOG="$STATE/logs/action.log"

mkdir -p "$STATE/logs" 2>/dev/null
chmod 0700 "$STATE/logs" 2>/dev/null

echo "MiPush Spoof Next: starting full package scan (append mode)..."
echo "Details will be written to $STATE/logs/scan.log."
{
  echo "action_time=$(date '+%Y-%m-%dT%H:%M:%S%z')"
  echo "action=scan --append --full"
  echo "status=started"
} > "$LOG.tmp.$$" 2>/dev/null && chmod 0600 "$LOG.tmp.$$" 2>/dev/null && mv -f "$LOG.tmp.$$" "$LOG" 2>/dev/null

# --full is intentional: an upgraded module may retain an older options.conf.
# Action must remain a complete, hardened scan regardless of those persisted
# limits, while still appending to the user's existing automatic candidates.
"$MODDIR/bin/mipushctl" scan --append --full
status=$?
if [ "$status" -eq 0 ]; then
  echo "MiPush Spoof Next: scan finished."
  echo "Review candidates with mipushctl list; restart listed apps to apply changes."
  echo "status=ok" >> "$LOG" 2>/dev/null
else
  echo "MiPush Spoof Next: scan failed (exit $status). Check $STATE/logs/scan.log and action.log." >&2
  echo "status=error" >> "$LOG" 2>/dev/null
  echo "exit_code=$status" >> "$LOG" 2>/dev/null
fi
exit "$status"
