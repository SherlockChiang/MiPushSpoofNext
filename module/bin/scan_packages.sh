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
    com.topjohnwu.magisk|me.weishu.kernelsu|com.rifsxd.ksunext|me.bmax.apatch|org.lsposed.manager)
      continue
      ;;
  esac

  # Check package metadata first, then inspect every split APK. Hardened apps
  # may hide components or use obfuscated class names, so metadata is only a
  # positive fast path; a miss must continue into the archive scan.
  if command -v dumpsys >/dev/null 2>&1; then
    if ! dumpsys package "$package" > "$TMP/package-dump" 2>/dev/null; then
      echo "package_dump_failed=$package" >> "$TMP/errors"
      scan_incomplete=1
    else
      grep -q -i -E \
        'com\.xiaomi\.(mipush|push)(\.|/)|MiPush(Client)?|PushMessageHandler|XMPush(Service)?|MESSAGE_ARRIVED|RECEIVE_MESSAGE' \
        "$TMP/package-dump"
      component_status=$?
      if [ "$component_status" -eq 0 ]; then
        echo "$package component_marker" >> "$TMP/found"
        continue
      fi
      if [ "$component_status" -gt 1 ]; then
        echo "package_marker_scan_failed=$package" >> "$TMP/errors"
        scan_incomplete=1
      fi
    fi
  fi

  if ! pm path "$package" > "$TMP/apks" 2>/dev/null || [ ! -s "$TMP/apks" ]; then
    echo "package_path_failed=$package" >> "$TMP/errors"
    scan_incomplete=1
    continue
  fi

  found=0
  found_reason=
  package_failed=0
  while IFS= read -r apk_line; do
    case "$apk_line" in package:*) apk=${apk_line#package:} ;; *) continue ;; esac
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
      scan_incomplete=1
      continue
    fi

    # ART dexlist is useful when available, but raw archive scanning remains
    # authoritative because hardened/obfuscated packages may not expose names.
    fast_status=1
    fast_reason=dexlist_unavailable
    if [ "$scan_deep" = "true" ] && command -v dexlist >/dev/null 2>&1; then
      if dexlist "$apk" > "$TMP/dexlist" 2> "$TMP/dexlist.err"; then
        grep -q -i -E \
          'com([./])xiaomi([./])(mipush|push)|MiPush(Client)?|PushMessageHandler|XMPush(Service)?|mipush|xmpush' \
          "$TMP/dexlist"
        fast_status=$?
        if [ "$fast_status" -eq 0 ]; then
          found=1
          found_reason=dexlist_marker
          break
        fi
        if [ "$fast_status" -gt 1 ]; then
          echo "dexlist_marker_scan_failed=$package:$apk" >> "$TMP/errors"
          scan_incomplete=1
          continue
        fi
        fast_reason=dexlist_no_public_marker
      else
        echo "dexlist_failed=$package:$apk" >> "$TMP/errors"
        fast_reason=dexlist_failed_deep_fallback
      fi
    fi

    if ! unzip -l "$apk" > "$TMP/archive-list" 2>/dev/null; then
      echo "apk_list_failed=$package:$apk" >> "$TMP/errors"
      package_failed=1
      continue
    fi
    awk '$NF ~ /^(AndroidManifest\.xml|resources\.arsc|classes([0-9]+)?\.dex|lib\/[^\/]+\/[^\/]+\.so)$/ { print $NF }' \
      "$TMP/archive-list" > "$TMP/scan-entries" || {
      echo "dex_list_failed=$package:$apk" >> "$TMP/errors"
      package_failed=1
      continue
    }
    while IFS= read -r entry; do
      [ -n "$entry" ] || continue
      # Writing every dex to a temporary file is acceptable only in the
      # deep path lets us distinguish a corrupt/truncated ZIP from a valid
      # binary with no marker. Search dex, native libraries, and resources.
      if ! unzip -p "$apk" "$entry" > "$TMP/entry-bytes" 2>/dev/null; then
        echo "entry_extract_failed=$package:$apk:$entry" >> "$TMP/errors"
        package_failed=1
        break
      fi
      grep -q -i -E \
        'com([./])xiaomi([./])(mipush|push)|MiPush(Client)?|PushMessageHandler|XMPush(Service)?|mipush|xmpush|MESSAGE_ARRIVED|RECEIVE_MESSAGE' \
        "$TMP/entry-bytes"
      grep_status=$?
      if [ "$grep_status" -eq 0 ]; then
        found=1
        found_reason=dex_marker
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

  if [ "$package_failed" -ne 0 ]; then
    scan_incomplete=1
  elif [ "$found" -ne 0 ]; then
    echo "$package $found_reason" >> "$TMP/found"
  fi
done < "$TMP/packages"

awk '{ print $1 }' "$TMP/found" > "$TMP/found-packages" || fail_scan "cannot read scan result"
sort -u "$TMP/found-packages" > "$TMP/result" || fail_scan "cannot sort scan result"
found_count=$(wc -l < "$TMP/result" | tr -d ' ')
previous_count=0
if [ "$APPEND" -eq 1 ] && [ -f "$OUTPUT" ]; then
  previous_count=$(grep -E -c '^[A-Za-z0-9._-]+$' "$OUTPUT" 2>/dev/null || true)
  {
    grep -E '^[A-Za-z0-9._-]+$' "$OUTPUT" 2>/dev/null || true
    cat "$TMP/result"
  } | awk 'NF && !seen[$0]++' > "$TMP/merged" || fail_scan "cannot merge scan result"
  mv -f "$TMP/merged" "$TMP/result" || fail_scan "cannot finalize merged scan result"
fi
# Create the replacement inode inside the protected state directory. A
# cross-directory rename from /data/local/tmp can retain the wrong SELinux
# context on some Android/provider combinations.
PUBLISH_TMP="$OUTPUT.tmp.$$"
rm -f "$PUBLISH_TMP" || fail_scan "cannot replace temporary scan result"
cat "$TMP/result" > "$PUBLISH_TMP" || fail_scan "cannot copy scan result"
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
    *) rule=unknown; action=unknown ;;
  esac
  mode=$(ctl mode "$package")
  mode=$(echo "${mode##*: }" | tr -d '[:space:]')
  case "$mode" in
    excluded) action=skip ;;
    inherit|full|properties|build|observe) ;;
    *) [ "$mode" = invalid ] || mode="invalid:${mode:-unreadable}"; action=skip ;;
  esac
  echo "candidate=$package reason=${reason:-unknown} rule=$rule mode=$mode action=$action" \
    "hardening=$(hardening_of "$package")" >> "$TMP/decisions"
done < "$OUTPUT"

count=$(wc -l < "$OUTPUT" | tr -d ' ')
{
  echo "scan_time=$(date '+%Y-%m-%dT%H:%M:%S%z')"
  echo "append_mode=$APPEND"
  echo "new_detected=$found_count"
  echo "retained=$previous_count"
  if [ "$scan_incomplete" -eq 0 ]; then
    echo "status=ok"
  else
    echo "status=ok_with_skips"
    skipped_count=$(wc -l < "$TMP/skipped" | tr -d ' ')
    skipped_large=$(grep -c '^apk_skipped_large=' "$TMP/skipped" 2>/dev/null || true)
    skipped_fast=$(grep -c -E '^(apk_deep_scan_disabled|package_fast_scan_no_marker)=' \
      "$TMP/skipped" 2>/dev/null || true)
    skipped_component=$(grep -c '^package_fast_scan_no_marker=' "$TMP/skipped" 2>/dev/null || true)
    echo "skipped_total=$skipped_count"
    echo "skipped_fast=$skipped_fast"
    echo "skipped_component=$skipped_component"
    echo "skipped_large=$skipped_large"
    sed 's/^/skipped=/' "$TMP/skipped"
    error_count=$(wc -l < "$TMP/errors" | tr -d ' ')
    echo "errors=$error_count"
    sed 's/^/error=/' "$TMP/errors"
  fi
  echo "detected=$count"
  sed 's/^/package=/' "$OUTPUT"
  cat "$TMP/decisions"
} > "$LOG.tmp.$$"
if ! chmod 0600 "$LOG.tmp.$$" || ! mv -f "$LOG.tmp.$$" "$LOG"; then
  rm -f "$LOG.tmp.$$"
  echo "Warning: rules were updated, but the scan log could not be published." >&2
fi

if [ "$APPEND" -eq 1 ]; then
  echo "Appended $found_count newly detected app(s); retained $previous_count existing candidate(s)."
else
  echo "Detected $count app(s) containing MiPush SDK markers:"
fi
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
