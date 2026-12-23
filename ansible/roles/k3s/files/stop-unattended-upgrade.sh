#!/bin/sh
# Stop a running unattended-upgrade on a freshly booted node, cleanly, without disabling the timers.
#
# Facts (harlton/jast, Dec 23): the first-boot run is apt-daily-upgrade.service (KillMode=process) ->
# apt.systemd.daily -> `/usr/bin/python3 /usr/bin/unattended-upgrade` (and a forked child with the same
# cmdline during each dpkg run). On SIGTERM it only sets a flag, finishes the current dpkg run, then stops
# (about 18 s on harlton). unattended-upgrade-shutdown --wait-for-signal is a different, permanent process
# and must never be signalled; the default pattern cannot match it.
#
# stdout (one marker per line, parsed by the role): stopped | repaired | nothing to stop
# Diagnostics go to stderr. Exit 1 if it could not stop in time (never SIGKILLs a dpkg run unless GT_UU_KILL=1).
#
# Overrides (for tests): GT_UU_PATTERN (ERE for pgrep -f), GT_UU_WAIT (whole seconds), GT_UU_POLL (whole seconds),
# GT_UU_KILL (1 = SIGKILL after the wait), GT_SYSTEMCTL, GT_DPKG, GT_FUSER, GT_LOCK, GT_UNITS.

PATTERN=${GT_UU_PATTERN:-'^/usr/bin/python3 /usr/bin/unattended-upgrade( |$)'}
WAIT=${GT_UU_WAIT:-900}
POLL=${GT_UU_POLL:-2}
KILL=${GT_UU_KILL:-0}
SYSTEMCTL=${GT_SYSTEMCTL:-systemctl}
DPKG=${GT_DPKG:-dpkg}
FUSER=${GT_FUSER:-fuser}
LOCK=${GT_LOCK:-/var/lib/dpkg/lock-frontend}
UNITS=${GT_UNITS:-apt-daily-upgrade.service apt-daily.service}

changed=0
repaired=0

log() { echo "stop-unattended-upgrade: $*" >&2; }

# matching pids, minus this script
uu_pids() {
    pgrep -f -- "$PATTERN" 2>/dev/null | grep -v -x "$$"
}

# only the top-level processes: a forked child (same cmdline) is left to finish its dpkg run
uu_top_pids() {
    all=$(uu_pids)
    for p in $all; do
        pp=$(ps -o ppid= -p "$p" 2>/dev/null | tr -d ' ')
        echo "$all" | grep -q -x "$pp" || echo "$p"
    done
}

lock_held() {
    if command -v "$FUSER" >/dev/null 2>&1; then
        "$FUSER" "$LOCK" >/dev/null 2>&1
    else
        lslocks -n -o PATH 2>/dev/null | grep -q -x -F "$LOCK"
    fi
}

busy() {
    [ -n "$(uu_pids)" ] || lock_held
}

# 1. the units that started it (timers stay enabled)
for u in $UNITS; do
    state=$("$SYSTEMCTL" is-active "$u" 2>/dev/null)
    case "$state" in
        active | activating | deactivating)
            log "stopping $u ($state)"
            timeout 120 "$SYSTEMCTL" stop "$u" || { log "could not stop $u"; exit 1; }
            changed=1
            ;;
    esac
done

# 2. ask unattended-upgrade to stop after the current dpkg run
pids=$(uu_top_pids)
if [ -n "$pids" ]; then
    log "SIGTERM to unattended-upgrade: $(echo "$pids" | tr '\n' ' ')"
    # shellcheck disable=SC2086
    kill -TERM $pids 2>/dev/null
    changed=1
fi

waited=0
if [ "$changed" = 1 ]; then
    while busy && [ "$waited" -lt "$WAIT" ]; do
        sleep "$POLL"
        waited=$((waited + POLL))
    done
    if busy; then
        if [ "$KILL" = 1 ] && [ -n "$(uu_pids)" ]; then
            log "still running after ${WAIT}s, GT_UU_KILL=1: SIGKILL"
            # shellcheck disable=SC2046
            kill -KILL $(uu_pids) 2>/dev/null
            sleep "$POLL"
        fi
        if [ -n "$(uu_pids)" ]; then
            log "unattended-upgrade still running after ${WAIT}s (a dpkg run in progress); not killing it. Retry, or set GT_UU_KILL=1"
            exit 1
        fi
        if lock_held; then
            log "dpkg lock $LOCK still held after ${WAIT}s by something other than unattended-upgrade"
            exit 1
        fi
    fi
fi

# 3. an interrupted dpkg leaves packages half-configured
# (not while someone else holds the lock: dpkg would fail on it, and that is not ours to wait for)
if lock_held; then
    log "dpkg lock held by another process; skipping the dpkg --audit repair"
elif [ -n "$("$DPKG" --audit 2>/dev/null)" ]; then
    log "dpkg --audit reports a problem; dpkg --configure -a"
    "$DPKG" --configure -a --force-confold >&2 || { log "dpkg --configure -a failed"; exit 1; }
    repaired=1
fi

[ "$changed" = 1 ] && echo stopped
[ "$repaired" = 1 ] && echo repaired
[ "$changed" = 0 ] && [ "$repaired" = 0 ] && echo "nothing to stop"
exit 0
