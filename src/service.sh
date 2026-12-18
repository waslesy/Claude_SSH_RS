export LC_ALL=C
props=$(/usr/bin/systemctl show --no-pager -p LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,NRestarts,MemoryCurrent,MemoryPeak,MemoryMax,EffectiveMemoryMax,TasksCurrent,TasksMax,CPUUsageNSec,InvocationID,ControlGroup,OOMPolicy -- "$unit" 2>&1)
rc=$?
case "$props" in
 *'Access denied'*|*'Permission denied'*) echo State=permission_denied; exit 0;;
 *'LoadState=not-found'*|*'could not be found'*) echo State=not_found; exit 0;;
 *'LoadState='*) test "$rc" -eq 0 || { echo State=unavailable; exit 0; };;
 *) echo State=unavailable; exit 0;;
esac
printf '%s\n' "$props" | /usr/bin/awk -F= '$1 != "ControlGroup" {print}'
cg=$(printf '%s\n' "$props" | /usr/bin/awk -F= '$1=="ControlGroup" {print $2; exit}')
# Current cgroup only. A cumulative kill count is NOT the cause of the last exit.
case "$cg" in
 *'/../'*|*'/./'*|'') ;;
 /*/"$unit")
    events="/sys/fs/cgroup$cg/memory.events.local"
    if test -r "$events"; then
        /usr/bin/awk '$1=="oom_kill" || $1=="oom" || $1=="max" {print "cgroup_" $1 "=" $2}' "$events" 2>/dev/null
    fi;;
esac
# Preserve the producer status even in POSIX shells. Never request the free-form
# MESSAGE field from PID 1. UNIT and _PID are exact journal filters, not globs.
{
    /usr/bin/journalctl --system --no-pager -b -n 16 -r -o json --output-fields=MESSAGE_ID,UNIT_RESULT,INVOCATION_ID _PID=1 "UNIT=$unit" MESSAGE_ID=d9b373ed55a64feb8242e02dbe79a49c MESSAGE_ID=fe6faa94e7774663a0da52717891d8ef MESSAGE_ID=d989611b15e44c9dbf31e3c81256e4ed MESSAGE_ID=be02cf6855d2428ba40df7e9d022f03d 2>&1
    printf '\nExit=%s\n' "$?"
} | /usr/bin/awk '
/^Exit=[0-9]+$/ {print; next}
/^\{/ {print "Record=" $0; next}
/insufficient permissions|Permission denied|not seeing messages from other users/ {print "Denied=1"; next}
/^-- No entries --|^Users in groups |^Pass -q/ {next}
NF {print "QueryWarning=1"}'
# Application output is untrusted. Return only an aggregate; no message or
# keyword can synthesize a manager event. Include default-priority stderr.
{
    /usr/bin/journalctl --system --no-pager -b -n 8 -o json --output-fields=MESSAGE,PRIORITY "_SYSTEMD_UNIT=$unit" 2>&1
    printf '\nExit=%s\n' "$?"
} | /usr/bin/awk '
/^Exit=[0-9]+$/ {rc=substr($0,6); seen=1; next}
/^\{/ {n++; if ($0 !~ /"MESSAGE"[[:space:]]*:[[:space:]]*"/) unavailable++;
 else if (tolower($0) ~ /error|failed|exception|panic|timed out|no space left|permission denied/) hints++;
 next}
/insufficient permissions|Permission denied|not seeing messages from other users/ {denied=1; next}
/^-- No entries --|^Users in groups |^Pass -q/ {next}
NF {bad=1}
END {print "AppJournal=" (n && (denied || bad || !seen || rc || unavailable) ? "partial" : denied ? "permission_denied" : bad || !seen || rc ? "unavailable" : n ? "ok" : "no_records");
 if (n) {print "app_records=" n; print "app_unreadable=" unavailable+0; print "app_error_hints=" hints+0}}'
