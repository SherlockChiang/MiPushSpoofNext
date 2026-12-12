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

BLACKLIST="${SCRIPT_DIR%/bin}/defaults/blacklist.conf"
STATE=/data/adb/mipush-spoof-next
OUTPUT="$STATE/packages.auto.txt"
CACHE="$STATE/scan.cache"
LOG="$STATE/logs/scan.log"
LOCK="$STATE/.scan.lock"
TMP=
PUBLISH_TMP=
LOCK_HELD=0
LOCK_TOKEN=
umask 077
export LC_ALL=C
started=$(date +%s)

cleanup() {
  [ -z "$TMP" ] || rm -rf "$TMP"
  [ -z "$PUBLISH_TMP" ] || rm -f "$PUBLISH_TMP"
  rm -f "$LOG.tmp.$$"
  rm -f "$CACHE.tmp.$$"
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

# Expand the old [./] alternatives once. BusyBox regex matching can take minutes
# on a single long binary line. Prefer a binary-safe fixed-string search.
{
  for prefix in com.xiaomi com/xiaomi; do
    for segment in .mipush /mipush .push /push; do
      printf '%s%s.\n%s%s/\n' "$prefix" "$segment" "$prefix" "$segment"
    done
  done
  printf '%s\n' MiPushClient XMPushService permission.MIPUSH_RECEIVE
} > "$TMP/markers" || fail_scan "cannot prepare SDK markers"
binary_grep=
for tool in /system/bin/grep grep; do
  if printf 'before\000com/xiaomi/mipush/sdk\000' | "$tool" -aFc -f "$TMP/markers" >/dev/null 2>&1; then
    binary_grep=$tool
    break
  fi
done
contains_marker() {
  if [ -n "$binary_grep" ]; then
    "$binary_grep" -aFq -f "$TMP/markers" "$1"
  else
    tr '\000' '\n' < "$1" | grep -Fq -f "$TMP/markers"
  fi
}

# Count matches to drain the stream. Check unzip separately because POSIX sh
# returns only the final command's exit status for a pipeline.
scan_entry() {
  if [ -z "$binary_grep" ]; then
    unzip -p "$1" "$2" > "$TMP/entry-bytes" 2>/dev/null || return 2
    contains_marker "$TMP/entry-bytes"
    return
  fi
  (
    unzip -p "$1" "$2" 2>/dev/null && echo "$entry_index" > "$TMP/extracted"
  ) | "$binary_grep" -aFc -f "$TMP/markers" > /dev/null
  status=$?
  read -r completed < "$TMP/extracted" && [ "$completed" = "$entry_index" ] || return 2
  return "$status"
}
entry_index=0
: > "$TMP/extracted" || fail_scan "cannot initialize extraction status"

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

# Inspect base and split metadata in batches. Only installations with a
# dedicated base.apk directory have a predictable split layout.
apk_stamps() {
  set --
  while IFS= read -r line; do
    case "$line" in package:/*=*) ;; *) continue ;; esac
    path=${line#package:}
    path=${path%=*}
    case "$path" in
      */base.apk) set -- "$@" "${path%/*}"/*.apk ;;
      *) continue ;;
    esac
    if [ "$#" -ge 128 ]; then
      stat -c '%n %i:%s:%Y:%Z' "$@" || return 1
      set --
    fi
  done < "$TMP/packages"
  [ "$#" -eq 0 ] || stat -c '%n %i:%s:%Y:%Z' "$@"
}

# Include the search options and matcher revision. A full scan always reads
# the archives again. An incomplete stamp set cannot establish a cache hit.
cache_key="2:$scan_deep:$scan_max_apk_bytes"
if ! apk_stamps > "$TMP/stamps" 2>/dev/null; then
  : > "$TMP/stamps"
fi
: > "$TMP/old-cache" || fail_scan "cannot prepare cache"
if [ "$FULL" -eq 0 ] && [ -f "$CACHE" ]; then
  cat "$CACHE" > "$TMP/old-cache" || : > "$TMP/old-cache"
fi
awk -v key="$cache_key" '
  FILENAME == ARGV[1] {
    if (NF != 2) next
    path=$1
    sub(/\/[^\/]+\.apk$/, "", path)
    files[path]=files[path] "|" $1 ":" $2
    present[$1]=1
    next
  }
  FILENAME == ARGV[2] {
    if (NF != 4) next
    stamp[$1]=$2; result[$1]=$3; packer[$1]=$4
    next
  }
  FILENAME == ARGV[3] {
    if ($0 !~ /^package:.*=/) next
    path=$0
    sub(/^package:/, "", path)
    sub(/=[^=]*$/, "", path)
    pkg=$0
    sub(/^.*=/, "", pkg)
    dir=path
    sub(/\/[^\/]+\.apk$/, "", dir)
    id=(path in present && path == dir "/base.apk" ? key files[dir] : "-")
    reuse=(id != "-" && id == stamp[pkg])
    print pkg, id, (reuse ? result[pkg] : "-"), (reuse ? packer[pkg] : "-")
  }
' "$TMP/stamps" "$TMP/old-cache" "$TMP/packages" > "$TMP/plan" || fail_scan "cannot prepare scan plan"

scan_incomplete=0
cache_hits=0
package_total=$(wc -l < "$TMP/packages" | tr -d ' ')
package_index=0
echo "MiPush scan: inspecting $package_total package records..."
while read -r package _stamp cached _packer; do
  package_index=$((package_index + 1))
  if [ "$package_index" -eq 1 ] || [ $((package_index % 10)) -eq 0 ]; then
    echo "MiPush scan: processing $package_index/$package_total ($cache_hits cached)..."
  fi
  case "$package" in
    ''|*[!A-Za-z0-9._-]*|android|android.*|com.android.*|com.google.*|com.xiaomi.xmsf|com.tencent.mm|top.trumeet.mipush|\
    com.topjohnwu.magisk|me.weishu.kernelsu|com.rifsxd.ksunext|me.bmax.apatch|org.lsposed.manager)
      continue
      ;;
  esac

  if grep -Fqx -e "$package" "$TMP/receivers" 2>/dev/null; then
    echo "$package registered_receiver" >> "$TMP/found"
    continue
  fi
  case "$cached" in
    miss) echo "$package" >> "$TMP/misses" || fail_scan "cannot record cached miss" ;;
    dex_marker|resource_marker|native_marker|dexlist_marker)
      echo "$package $cached" >> "$TMP/found" || fail_scan "cannot record cached hit" ;;
    *) cached= ;;
  esac
  if [ -n "$cached" ]; then
    cache_hits=$((cache_hits + 1))
    continue
  fi
  # Check package metadata first, then inspect every split APK. Hardened apps
  # may hide components or use obfuscated class names, so metadata is only a
  # positive fast path; a miss must continue into the archive scan.
  # package_failed means this package could not be fully inspected: unless a
  # marker is found anyway, its previous candidate state is kept as it was.
  package_failed=0
  receiver_unknown=0
  if command -v dumpsys >/dev/null 2>&1; then
    if ! dumpsys package "$package" > "$TMP/package-dump" 2>/dev/null; then
      echo "package_dump_failed=$package" >> "$TMP/errors"
      package_failed=1
      receiver_unknown=1
    elif has_receiver "$package"; then
      echo "$package registered_receiver" >> "$TMP/found"
      continue
    else
      contains_marker "$TMP/package-dump"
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

    # The archive scan remains authoritative if the optional dexlist probe fails.
    if [ "$scan_deep" = "true" ] && command -v dexlist >/dev/null 2>&1; then
      if dexlist "$apk" > "$TMP/dexlist" 2> "$TMP/dexlist.err"; then
        contains_marker "$TMP/dexlist"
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
      entry_index=$((entry_index + 1))
      scan_entry "$apk" "$entry"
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
        echo "entry_scan_failed=$package:$apk:$entry" >> "$TMP/errors"
        package_failed=1
        break
      fi
    done < "$TMP/scan-entries"
    [ "$found" -eq 0 ] || break
  done < "$TMP/apks"

  if [ "$found" -ne 0 ]; then
    # Without package metadata the receiver check is open, so this is never cached.
    [ "$receiver_unknown" -eq 0 ] || found_reason=receiver_unknown
    echo "$package $found_reason" >> "$TMP/found"
  elif [ "$package_failed" -ne 0 ]; then
    echo "$package" >> "$TMP/failed"
    scan_incomplete=1
  else
    echo "$package" >> "$TMP/misses" || fail_scan "cannot record verified miss"
  fi
done < "$TMP/plan"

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
: > "$TMP/previous-rules" || fail_scan "cannot initialize previous result"
if [ -f "$OUTPUT" ]; then
  cat "$OUTPUT" > "$TMP/previous-rules" || fail_scan "cannot read previous candidates"
fi
awk '{
  sub(/^#review /, "")
  sub(/ #receiver$/, "")
  if ($0 ~ /^[A-Za-z0-9._-]+$/) print
}' "$TMP/previous-rules" > "$TMP/previous" || fail_scan "cannot read previous candidates"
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
# "package #receiver" turns an app on by default. "#review package" lists it but leaves it off:
# blacklisted apps, and apps with SDK strings but no MiPush receiver, which cannot use MiPush
# whatever identity they see. A package not judged this time keeps its earlier default.
sed -e 's/#.*//' -e 's/[[:space:]]//g' "$BLACKLIST" > "$TMP/blacklist" || \
  fail_scan "cannot read the blacklist"
awk '
  FILENAME == ARGV[1] { reason[$1]=$2; next }
  FILENAME == ARGV[2] { if ($2 == "#receiver") earlier[$1]=1; next }
  FILENAME == ARGV[3] { blacklisted[$1]=1; next }
  {
    why=($1 in reason) ? reason[$1] : "receiver_unknown"
    on=(why == "registered_receiver" || (why == "receiver_unknown" && ($1 in earlier)))
    if (on && !($1 in blacklisted)) print $1 " #receiver"
    else print "#review " $1
  }
' "$TMP/found" "$TMP/previous-rules" "$TMP/blacklist" "$TMP/result" > "$PUBLISH_TMP" || \
  fail_scan "cannot publish candidates"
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

# Get live consent and mode information once, even on cache hits.
"$MPSN_BUSYBOX" sh "$SCRIPT_DIR/mipushctl" apps < /dev/null > "$TMP/apps" 2>/dev/null || : > "$TMP/apps"
: > "$TMP/decisions" || fail_scan "cannot initialize decision log"
while IFS= read -r package; do
  [ -n "$package" ] || continue
  reason=$(awk -v package="$package" '$1 == package { print $2; exit }' "$TMP/found")
  info=$(awk -v pkg="$package" '$2 == pkg {print $1, $3; exit}' "$TMP/apps")
  case "${info%% *}" in
    default) rule=default_on; action=inject ;;
    blacklisted) rule=blacklist; action=skip ;;
    disabled) rule=manual_deny; action=skip ;;
    enabled) rule=manual_allow; action=inject ;;
    custom) rule=custom; action=per_process ;;
    outdated) rule=version_review; action=skip ;;
    pending) rule=review; action=skip ;;
    *) rule=unknown; action=unknown ;;
  esac
  mode=${info#* }
  case "$mode" in
    excluded) action=skip ;;
    inherit|full|properties|build|observe) ;;
    *) [ "$mode" = invalid ] || mode="invalid:${mode:-unreadable}"; action=skip ;;
  esac
  packer=$(awk -v pkg="$package" '$1 == pkg {print $4; exit}' "$TMP/plan")
  case "$packer" in
    none|jiagu|legu|bangcle|ijiami|baidu) ;;
    *) packer=$(hardening_of "$package") ;;
  esac
  echo "candidate=$package reason=${reason:-retained} rule=$rule mode=$mode action=$action" \
    "hardening=$packer" >> "$TMP/decisions"
done < "$TMP/result"

# Keep discovery hints only. Skipped and failed inspections are retried.
if awk '
  FILENAME == ARGV[1] { result[$1]="miss"; next }
  FILENAME == ARGV[2] { result[$1]=$2; next }
  FILENAME == ARGV[3] { packer[substr($1,11)]=substr($6,11); next }
  $2 != "-" && ($1 in result) { print $1, $2, result[$1], ($1 in packer ? packer[$1] : "-") }
' "$TMP/misses" "$TMP/found" "$TMP/decisions" "$TMP/plan" > "$CACHE.tmp.$$"; then
  mv -f "$CACHE.tmp.$$" "$CACHE" || echo "Could not save scan cache." >&2
fi

count=$(count_lines "$TMP/result")
active_count=$(awk '/ action=(inject|per_process) / { count++ } END { print count + 0 }' "$TMP/decisions")
elapsed=$(( $(date +%s) - started ))
{
  echo "scan_time=$(date '+%Y-%m-%dT%H:%M:%S%z')"
  echo "elapsed_seconds=$elapsed"
  echo "cache_hits=$cache_hits"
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
  echo "active=$active_count"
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
echo "Scan completed in ${elapsed}s ($cache_hits cached). $active_count of $count app(s) are on."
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
echo "Reopen the listed apps to apply changes; no reboot is needed."
echo "If an app stops opening properly, turn it off in the WebUI or run: mipushctl app <package> disable --apply"
if [ "$scan_incomplete" -ne 0 ]; then
  echo "Some APKs or package metadata could not be fully scanned; inspect $LOG or add them manually." >&2
fi
