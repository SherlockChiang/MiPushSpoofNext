#!/system/bin/sh

SCRIPT_DIR=${0%/*}
if [ "${MPSN_ASH_STANDALONE:-0}" != "1" ]; then
  exec "$SCRIPT_DIR/mipushctl" scan "$@"
fi

APPEND=0
FULL=0
for argument in "$@"; do
  case "$argument" in
    '') ;;
    --append) APPEND=1 ;;
    --full) FULL=1 ;;
    *) echo "scan_packages.sh accepts only --append/--full" >&2; exit 2 ;;
  esac
done

STATE=/data/adb/mipush-spoof-next
OUTPUT="$STATE/packages.auto.txt"
LOG="$STATE/logs/scan.log"
LOCK="$STATE/.scan.lock"
TMP=
PUBLISH_TMP=
LOCK_HELD=0
LOCK_TOKEN=
umask 077

cleanup() {
  [ -z "$TMP" ] || rm -rf "$TMP"
  [ -z "$PUBLISH_TMP" ] || rm -f "$PUBLISH_TMP"
  rm -f "$LOG.tmp.$$"
  if [ "$LOCK_HELD" -ne 0 ] && [ -n "$LOCK_TOKEN" ] && [ -f "$LOCK/token" ]; then
    owner_token=
    read -r owner_token < "$LOCK/token"
    [ "$owner_token" = "$LOCK_TOKEN" ] && rm -rf "$LOCK"
  fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM

fail_scan() {
  reason=$1
  {
    echo "scan_time=$(date '+%Y-%m-%dT%H:%M:%S%z')"
    echo "status=error"
    echo "reason=$reason"
    echo "previous_rules_preserved=true"
    [ -z "$TMP" ] || sed 's/^/detail=/' "$TMP/errors" 2>/dev/null
  } > "$LOG.tmp.$$" && chmod 0600 "$LOG.tmp.$$" && mv -f "$LOG.tmp.$$" "$LOG"
  echo "MiPush scan failed: $reason. Previous automatic rules were preserved." >&2
  exit 1
}

mkdir -p "$STATE/logs" || exit 1
chmod 0700 "$STATE" "$STATE/logs" || exit 1
current_boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
if ! mkdir "$LOCK" 2>/dev/null; then
  active=0
  # A PID alone is not enough: after a reboot Android can reuse it for an
  # unrelated process while /data/adb still contains the old lock directory.
  # Give a just-created lock a moment to publish its owner before classifying it.
  [ -f "$LOCK/pid" ] || sleep 1
  if [ -f "$LOCK/pid" ]; then
    read -r lock_pid < "$LOCK/pid"
    lock_boot_id=
    [ ! -f "$LOCK/boot_id" ] || read -r lock_boot_id < "$LOCK/boot_id"
    boot_matches=1
    if [ -n "$current_boot_id" ] && [ -n "$lock_boot_id" ]; then
      [ "$lock_boot_id" = "$current_boot_id" ] || boot_matches=0
    fi
    case "$lock_pid" in
      ''|*[!0-9]*) ;;
      *)
        if [ "$boot_matches" -ne 0 ] && kill -0 "$lock_pid" 2>/dev/null && \
          tr '\000' ' ' < "/proc/$lock_pid/cmdline" 2>/dev/null | \
            grep -Fq 'scan_packages.sh'; then
          active=1
        fi
        ;;
    esac
  fi
  if [ "$active" -ne 0 ]; then
    echo "Another MiPush package scan is already running." >&2
    exit 1
  fi
  rm -rf "$LOCK" || exit 1
  mkdir "$LOCK" || exit 1
fi
LOCK_HELD=1
LOCK_TOKEN="$$.${current_boot_id:-unknown}"
echo "$LOCK_TOKEN" > "$LOCK/token" || fail_scan "cannot create scan lock token"
echo "$$" > "$LOCK/pid" || fail_scan "cannot create scan lock owner"
[ -z "$current_boot_id" ] || echo "$current_boot_id" > "$LOCK/boot_id" || \
  fail_scan "cannot record scan lock boot ID"
# Android 16 package-service commands can return a Binder transaction error when
# their stdout is redirected to the KernelSU-owned /data/adb tree. Keep the
# private transient scan workspace in /data/local/tmp and publish only the final
# 0600 result/log under the protected state directory.
TMP=$(mktemp -d /data/local/tmp/mipush-spoof-next.XXXXXXXX) || \
  fail_scan "cannot create private temporary directory under /data/local/tmp"
chmod 0700 "$TMP" || fail_scan "cannot secure temporary directory"
: > "$TMP/found" || fail_scan "cannot initialize scan result"
: > "$TMP/errors" || fail_scan "cannot initialize error log"
: > "$TMP/skipped" || fail_scan "cannot initialize skip log"

if ! command -v cmd >/dev/null 2>&1 || ! command -v pm >/dev/null 2>&1 || \
   ! command -v unzip >/dev/null 2>&1; then
  fail_scan "required cmd, pm, or BusyBox unzip command is unavailable"
fi

scan_system_apps=true
scan_deep=true
scan_max_apk_bytes=0
if [ -f "$STATE/options.conf" ]; then
  scan_system_apps=$(awk -F= '$1 == "scan_system_apps" { print $2; exit }' \
    "$STATE/options.conf" 2>/dev/null)
  scan_deep=$(awk -F= '$1 == "scan_deep" { print $2; exit }' \
    "$STATE/options.conf" 2>/dev/null)
  configured_max=$(awk -F= '$1 == "scan_max_apk_bytes" { print $2; exit }' \
    "$STATE/options.conf" 2>/dev/null)
  case "$configured_max" in
    ''|*[!0-9]*) ;;
    *) scan_max_apk_bytes=$configured_max ;;
  esac
fi
if [ "$FULL" -eq 1 ]; then
  scan_system_apps=true
  scan_deep=true
  scan_max_apk_bytes=0
fi
scan_rc=0
if [ "$scan_system_apps" = "true" ]; then
  cmd package list packages -f > "$TMP/packages" 2> "$TMP/package-list.err" || scan_rc=$?
else
  cmd package list packages -3 -f > "$TMP/packages" 2> "$TMP/package-list.err" || scan_rc=$?
fi
if [ "$scan_rc" -ne 0 ]; then
  fail_scan "package enumeration failed"
fi

# SDK names are discovery hints. Only a registered receiver selects a new app.
MARKERS='com[./]xiaomi[./](mipush|push)[./]|MiPushClient|XMPushService|permission\.MIPUSH_RECEIVE'
for action in RECEIVE_MESSAGE MESSAGE_ARRIVED; do
  if cmd package query-receivers --components -a "com.xiaomi.mipush.$action" \
      > "$TMP/query" 2>> "$TMP/package-list.err"; then
    awk -F/ 'NF == 2 && $1 ~ /^[A-Za-z0-9._]+$/ && $2 ~ /^[A-Za-z0-9._$]+$/ {print $1}' \
      "$TMP/query" >> "$TMP/receivers" || fail_scan "cannot read receiver list"
  fi
done

# Older package managers may not support query-receivers. Match a filter
# belonging to this package in the receiver table, never a query or service.
has_receiver() {
  awk -v pkg="$1" '
    /^[^[:space:]]/ { receivers = ($0 == "Receiver Resolver Table:"); owned = 0 }
    receivers && / filter / { owned = (index($2, pkg "/") == 1) }
    receivers && owned && $1 == "Action:" && $2 ~ /^"com\.xiaomi\.mipush\.(RECEIVE_MESSAGE|MESSAGE_ARRIVED)"$/ {
      found = 1
      exit
    }
    END { exit !found }
  ' "$TMP/package-dump"
}

# Full installed set, independent of scan_system_apps, so append mode can drop
# candidates whose package has been uninstalled.
cmd package list packages > "$TMP/installed-raw" 2>> "$TMP/package-list.err" || \
  fail_scan "installed package enumeration failed"
sed -n 's/^package://p' "$TMP/installed-raw" > "$TMP/installed" || \
  fail_scan "cannot read installed package list"
: > "$TMP/failed" || fail_scan "cannot initialize failure list"
: > "$TMP/misses" || fail_scan "cannot initialize verified misses"

scan_incomplete=0
package_total=$(wc -l < "$TMP/packages" | tr -d ' ')
package_index=0
echo "MiPush scan: inspecting $package_total package records..."
while IFS= read -r line; do
  package_index=$((package_index + 1))
  if [ "$package_index" -eq 1 ] || [ $((package_index % 25)) -eq 0 ]; then
    echo "MiPush scan: inspected $package_index/$package_total package records..."
  fi
  case "$line" in
    package:*=*) ;;
    *) continue ;;
  esac

  record=${line#package:}
  package=${record##*=}
  case "$package" in
    ''|android|android.*|com.android.*|com.google.*|com.xiaomi.xmsf|com.tencent.mm|top.trumeet.mipush|\
    com.topjohnwu.magisk|me.weishu.kernelsu|com.rifsxd.ksunext|me.bmax.apatch|org.lsposed.manager|\
    com.sankuai.sailor.afooddelivery)
      continue
      ;;
  esac

  if grep -Fqx -e "$package" "$TMP/receivers" 2>/dev/null; then
    echo "$package registered_receiver" >> "$TMP/found"
    continue
  fi
  # Check package metadata first, then inspect every split APK. Hardened apps
  # may hide components or use obfuscated class names, so metadata is only a
  # positive fast path; a miss must continue into the archive scan.
  # package_failed means this package could not be fully inspected: unless a
  # marker is found anyway, its previous candidate state is kept as it was.
  package_failed=0
  if command -v dumpsys >/dev/null 2>&1; then
    if ! dumpsys package "$package" > "$TMP/package-dump" 2>/dev/null; then
      echo "package_dump_failed=$package" >> "$TMP/errors"
      package_failed=1
    elif has_receiver "$package"; then
      echo "$package registered_receiver" >> "$TMP/found"
      continue
    else
      grep -q -E "$MARKERS" "$TMP/package-dump"
      component_status=$?
      if [ "$component_status" -eq 0 ]; then
        echo "$package metadata_marker" >> "$TMP/found"
        continue
      fi
      if [ "$component_status" -gt 1 ]; then
        echo "package_marker_scan_failed=$package" >> "$TMP/errors"
        package_failed=1
      fi
    fi
  fi

  if ! pm path "$package" > "$TMP/apks" 2>/dev/null || [ ! -s "$TMP/apks" ]; then
    echo "package_path_failed=$package" >> "$TMP/errors"
    echo "$package" >> "$TMP/failed"
    scan_incomplete=1
    continue
  fi

  found=0
  found_reason=
  while IFS= read -r apk_line; do
    case "$apk_line" in
      package:*) apk=${apk_line#package:} ;;
      *) echo "invalid_apk_path=$package" >> "$TMP/errors"; package_failed=1; continue ;;
    esac
    [ -f "$apk" ] || { echo "apk_missing=$package:$apk" >> "$TMP/errors"; package_failed=1; continue; }

    # Bound the optional scan when explicitly configured. The default is
    # unlimited because large split APKs are common in hardened applications.
    apk_size=$(stat -c '%s' "$apk" 2>/dev/null) || {
      echo "apk_stat_failed=$package:$apk" >> "$TMP/errors"
      package_failed=1
      continue
    }
    case "$apk_size" in
      ''|*[!0-9]*)
        echo "apk_size_invalid=$package:$apk" >> "$TMP/errors"
        package_failed=1
        continue
        ;;
    esac
    if [ "$scan_max_apk_bytes" -ne 0 ] && [ "$apk_size" -gt "$scan_max_apk_bytes" ]; then
      echo "apk_skipped_large=$package:$apk:$apk_size" >> "$TMP/skipped"
      package_failed=1
      continue
    fi

    # ART dexlist is a deep-scan fast path only; the archive scan below remains
    # authoritative because hardened/obfuscated packages may not expose names.
    if [ "$scan_deep" = "true" ] && command -v dexlist >/dev/null 2>&1; then
      if dexlist "$apk" > "$TMP/dexlist" 2> "$TMP/dexlist.err"; then
        grep -q -E "$MARKERS" "$TMP/dexlist"
        fast_status=$?
        if [ "$fast_status" -eq 0 ]; then
          found=1
          found_reason=dexlist_marker
          break
        fi
        if [ "$fast_status" -gt 1 ]; then
          echo "dexlist_marker_scan_failed=$package:$apk" >> "$TMP/errors"
        fi
      else
        echo "dexlist_failed=$package:$apk" >> "$TMP/errors"
      fi
    fi

    if ! unzip -l "$apk" > "$TMP/archive-list" 2>/dev/null; then
      echo "apk_list_failed=$package:$apk" >> "$TMP/errors"
      package_failed=1
      continue
    fi
    # The standard scan reads the manifest and dex files. scan_deep adds the
    # resource table and native libraries, which is slower and matches more.
    if [ "$scan_deep" = "true" ]; then
      awk '$NF ~ /^(AndroidManifest\.xml|resources\.arsc|classes([0-9]+)?\.dex|lib\/[^\/]+\/[^\/]+\.so)$/ { print $NF }' \
        "$TMP/archive-list" > "$TMP/scan-entries"
    else
      awk '$NF ~ /^(AndroidManifest\.xml|classes([0-9]+)?\.dex)$/ { print $NF }' \
        "$TMP/archive-list" > "$TMP/scan-entries"
    fi || {
      echo "entry_list_failed=$package:$apk" >> "$TMP/errors"
      package_failed=1
      continue
    }
    if ! grep -Fqx AndroidManifest.xml "$TMP/scan-entries"; then
      echo "missing_manifest=$package:$apk" >> "$TMP/errors"
      package_failed=1
      continue
    fi
    while IFS= read -r entry; do
      [ -n "$entry" ] || continue
      # Extract to a file first so a corrupt/truncated ZIP is distinguishable
      # from a valid binary with no marker.
      if ! unzip -p "$apk" "$entry" > "$TMP/entry-bytes" 2>/dev/null; then
        echo "entry_extract_failed=$package:$apk:$entry" >> "$TMP/errors"
        package_failed=1
        break
      fi
      # Dex and ELF string tables are NUL separated; split on NUL so a grep
      # that stops at the first NUL of a line still sees every string.
      tr '\000' '\n' < "$TMP/entry-bytes" | grep -q -E "$MARKERS"
      grep_status=$?
      if [ "$grep_status" -eq 0 ]; then
        found=1
        case "$entry" in
          *.dex) found_reason=dex_marker ;;
          *.so) found_reason=native_marker ;;
          *) found_reason=resource_marker ;;
        esac
        break
      fi
      if [ "$grep_status" -gt 1 ]; then
        echo "entry_marker_scan_failed=$package:$apk:$entry" >> "$TMP/errors"
        package_failed=1
        break
      fi
    done < "$TMP/scan-entries"
    [ "$found" -eq 0 ] || break
  done < "$TMP/apks"

  if [ "$found" -ne 0 ]; then
    echo "$package $found_reason" >> "$TMP/found"
  elif [ "$package_failed" -ne 0 ]; then
    echo "$package" >> "$TMP/failed"
    scan_incomplete=1
  else
    echo "$package" >> "$TMP/misses" || fail_scan "cannot record verified miss"
  fi
done < "$TMP/packages"

# Print the lines of file $2 that are (mode "in") or are not (mode "out")
# listed in file $1. getline keeps this correct when either file is empty.
filter_lines() {
  awk -v list="$1" -v mode="$3" '
    BEGIN { while ((getline entry < list) > 0) listed[entry] = 1 }
    (($0 in listed) && mode == "in") || (!($0 in listed) && mode == "out")
  ' "$2"
}
count_lines() {
  wc -l < "$1" | tr -d ' '
}

awk '{ print $1 }' "$TMP/found" > "$TMP/found-packages" || fail_scan "cannot read scan result"
sort -u "$TMP/found-packages" > "$TMP/detected" || fail_scan "cannot sort scan result"
: > "$TMP/previous" || fail_scan "cannot initialize previous result"
: > "$TMP/old-review" || fail_scan "cannot initialize review list"
if [ -f "$OUTPUT" ]; then
  # Older scanners could auto-select Keeta. Never carry that selection forward.
  awk -v review="$TMP/old-review" '
    {
      pending = sub(/^#review /, "")
      if ($0 !~ /^[A-Za-z0-9._-]+$/ || $0 == "com.sankuai.sailor.afooddelivery") next
      if (pending) print > review
      print
    }
  ' "$OUTPUT" > "$TMP/previous" || fail_scan "cannot read previous candidates"
fi
# Carry over previous candidates the scan could not judge:
#   --append  keeps installed candidates that failed or were outside the scan;
#   rebuild   keeps only those whose inspection failed this time.
if [ "$APPEND" -eq 1 ]; then
  filter_lines "$TMP/installed" "$TMP/previous" in > "$TMP/present" || fail_scan "cannot merge scan result"
  filter_lines "$TMP/misses" "$TMP/present" out > "$TMP/kept" || fail_scan "cannot remove verified misses"
else
  filter_lines "$TMP/failed" "$TMP/previous" in > "$TMP/kept" || fail_scan "cannot merge scan result"
fi
filter_lines "$TMP/detected" "$TMP/kept" out > "$TMP/retained" || fail_scan "cannot merge scan result"
filter_lines "$TMP/previous" "$TMP/detected" out > "$TMP/new" || fail_scan "cannot merge scan result"
filter_lines "$TMP/installed" "$TMP/previous" out > "$TMP/uninstalled" || fail_scan "cannot merge scan result"
filter_lines "$TMP/misses" "$TMP/previous" in > "$TMP/stale" || fail_scan "cannot count verified misses"
cat "$TMP/detected" "$TMP/retained" > "$TMP/merged" || fail_scan "cannot merge scan result"
sort -u "$TMP/merged" > "$TMP/result" || fail_scan "cannot finalize scan result"
# Publish both states with one rename. Native rule parsing ignores comments.
filter_lines "$TMP/old-review" "$TMP/retained" in > "$TMP/review" || fail_scan "cannot retain review state"
awk '$2 != "registered_receiver" {print $1}' "$TMP/found" >> "$TMP/review" || fail_scan "cannot mark pending apps"
filter_lines "$TMP/review" "$TMP/result" out > "$TMP/allowed" || fail_scan "cannot select automatic rules"
review_count=$(count_lines "$TMP/review")
found_count=$(count_lines "$TMP/detected")
new_count=$(count_lines "$TMP/new")
retained_count=$(count_lines "$TMP/retained")
stale_count=$(count_lines "$TMP/stale")
pruned_count=0
[ "$APPEND" -eq 0 ] || pruned_count=$(count_lines "$TMP/uninstalled")
# Create the replacement inode inside the protected state directory. A
# cross-directory rename from /data/local/tmp can retain the wrong SELinux
# context on some Android/provider combinations.
PUBLISH_TMP="$OUTPUT.tmp.$$"
rm -f "$PUBLISH_TMP" || fail_scan "cannot replace temporary scan result"
cat "$TMP/allowed" > "$PUBLISH_TMP" || fail_scan "cannot copy automatic rules"
sed 's/^/#review /' "$TMP/review" >> "$PUBLISH_TMP" || fail_scan "cannot copy review list"
chmod 0600 "$PUBLISH_TMP" || fail_scan "cannot secure scan result"
chown 0:0 "$PUBLISH_TMP" || fail_scan "cannot set scan result ownership"
mv -f "$PUBLISH_TMP" "$OUTPUT" || fail_scan "cannot publish scan result"
PUBLISH_TMP=

# Name a commercial dex packer from the native library names in the APK listings.
# Security/risk-control SDKs (for example NetEase libnesec) are not packers and
# are deliberately not matched.
# This is informational only: hardened apps can work, but their anti-tamper
# startup is the first suspect when an injected app is killed on launch.
hardening_of() {
  pm path "$1" < /dev/null > "$TMP/hardening-apks" 2>/dev/null || { echo unknown; return; }
  marker=
  listed=0
  while IFS= read -r apk_line; do
    case "$apk_line" in package:*) apk=${apk_line#package:} ;; *) continue ;; esac
    unzip -l "$apk" > "$TMP/hardening-list" 2>/dev/null || continue
    listed=1
    marker=$(grep -o -E \
      'lib(jiagu|shella|shellx|SecShell|secexe|DexHelper|execmain|baiduprotect)[^/[:space:]]*\.so' \
      "$TMP/hardening-list" | head -n 1)
    [ -z "$marker" ] || break
  done < "$TMP/hardening-apks"
  [ "$listed" -ne 0 ] || { echo unknown; return; }
  case "$marker" in
    '') echo none ;;
    libjiagu*) echo jiagu ;;
    libshella*|libshellx*) echo legu ;;
    libSecShell*|libsecexe*|libDexHelper*) echo bangcle ;;
    libexecmain*) echo ijiami ;;
    libbaiduprotect*) echo baidu ;;
    *) echo unknown ;;
  esac
}

# The candidate list is only discovery. Report what the manual rules and
# package_modes.conf make of each candidate, using the CLI's own parsers.
ctl() {
  "$MPSN_BUSYBOX" sh "$SCRIPT_DIR/mipushctl" "$@" < /dev/null 2>/dev/null
}

: > "$TMP/decisions" || fail_scan "cannot initialize decision log"
while IFS= read -r package; do
  [ -n "$package" ] || continue
  reason=$(awk -v package="$package" '$1 == package { print $2; exit }' "$TMP/found")
  case "$(ctl app-status "$package")" in
    disabled) rule=manual_deny; action=skip ;;
    enabled) rule=manual_allow; action=inject ;;
    custom) rule=custom; action=per_process ;;
    auto-enabled) rule=auto_allow; action=inject ;;
    pending) rule=review; action=skip ;;
    *) rule=unknown; action=unknown ;;
  esac
  mode=$(ctl mode "$package")
  mode=$(echo "${mode##*: }" | tr -d '[:space:]')
  case "$mode" in
    excluded) action=skip ;;
    inherit|full|properties|build|observe) ;;
    *) [ "$mode" = invalid ] || mode="invalid:${mode:-unreadable}"; action=skip ;;
  esac
  echo "candidate=$package reason=${reason:-retained} rule=$rule mode=$mode action=$action" \
    "hardening=$(hardening_of "$package")" >> "$TMP/decisions"
done < "$TMP/result"

count=$(count_lines "$TMP/result")
{
  echo "scan_time=$(date '+%Y-%m-%dT%H:%M:%S%z')"
  echo "append_mode=$APPEND"
  echo "matched=$found_count"
  echo "new_detected=$new_count"
  echo "retained=$retained_count"
  echo "pruned_uninstalled=$pruned_count"
  echo "pruned_stale=$stale_count"
  sed 's/^/stale=/' "$TMP/stale"
  if [ "$scan_incomplete" -eq 0 ]; then
    echo "status=ok"
  else
    echo "status=ok_with_skips"
    echo "skipped_large=$(count_lines "$TMP/skipped")"
    sed 's/^/skipped=/' "$TMP/skipped"
    echo "errors=$(count_lines "$TMP/errors")"
    sed 's/^/error=/' "$TMP/errors"
    sed 's/^/unverified=/' "$TMP/failed"
  fi
  echo "detected=$count"
  echo "pending=$review_count"
  sed 's/^/package=/' "$TMP/allowed"
  sed 's/^/review=/' "$TMP/review"
  cat "$TMP/decisions"
} > "$LOG.tmp.$$"
if ! chmod 0600 "$LOG.tmp.$$" || ! mv -f "$LOG.tmp.$$" "$LOG"; then
  rm -f "$LOG.tmp.$$"
  echo "Warning: rules were updated, but the scan log could not be published." >&2
fi

if [ "$APPEND" -eq 1 ]; then
  echo "Append scan: $new_count new, $retained_count retained, $stale_count stale and $pruned_count uninstalled removed; $count candidate(s):"
else
  echo "Detected $count app(s) containing MiPush SDK markers ($new_count new):"
  [ "$retained_count" -eq 0 ] || \
    echo "Kept $retained_count earlier candidate(s) that could not be inspected this time."
fi
[ "$review_count" -eq 0 ] || echo "$review_count SDK-only candidate(s) require manual approval in the WebUI."
if [ "$count" -gt 0 ]; then
  awk '{
    delete field
    for (i = 2; i <= NF; i++) { split($i, pair, "="); field[pair[1]] = substr($i, length(pair[1]) + 2) }
    line = "  - " substr($1, 11) " (" field["action"] "; rule " field["rule"] ", mode " field["mode"] ")"
    if (field["hardening"] != "none" && field["hardening"] != "unknown") {
      line = line " [hardening: " field["hardening"] "]"
    }
    print line
  }' "$TMP/decisions"
else
  echo "  (none)"
fi
awk '{
  delete field
  for (i = 2; i <= NF; i++) { split($i, pair, "="); field[pair[1]] = substr($i, length(pair[1]) + 2) }
  if (field["action"] != "skip" && field["hardening"] != "none" && field["hardening"] != "unknown") {
    package = substr($1, 11)
    print "Note: " package " uses " field["hardening"] " hardening. If it is killed on launch, first try"
    print "  mipushctl mode " package " build --apply      (Build fields only, no JNI hooks)"
    print "and if it still dies: mipushctl app " package " disable --apply"
  }
}' "$TMP/decisions"
echo "Restart listed apps after editing rules. A reboot is not required for rule changes."
if [ "$scan_incomplete" -ne 0 ]; then
  echo "Some APKs or package metadata could not be fully scanned; inspect $LOG or add them manually." >&2
fi
