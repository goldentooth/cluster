#!/bin/sh
# gt-k3s-teardown.sh: tested teardown for k3s nodes installed by roles/k3s (binary only, no install
# script, so upstream's k3s-killall.sh / k3s-uninstall.sh do not exist on the nodes).
#
# Usage: gt-k3s-teardown.sh MODE [--yes-node HOST] [flags]
#   check            read-only; lists what is still present (k3s and old-Cilium leftovers); exit 1 if any
#   kill             stop the unit, kill shims and pods, unmount, delete CNI links and rules
#                    (kill and uninstall refuse while kubelet.service or containerd.service is active: the old cluster)
#   uninstall        kill + remove data dir, config, token, node password, unit files
#   cilium-cleanup   remove old Cilium leftovers (Pi 5s that ran the old cluster)
# Flags: --yes-node HOST (required except for check; must equal `hostname -s`),
#        --allow-cluster-init-host, --i-removed-the-member, --remove-binary,
#        --wipe-kubelet (kill/uninstall also remove /var/lib/cni, uninstall also /var/lib/kubelet; both
#        are kept otherwise),
#        --wipe-local-storage (uninstall also removes <data dir>/storage, the local-path volumes)
#
# TOUCHES ONLY: the unit files k3s.service / k3s-agent.service, /etc/rancher/k3s, /etc/rancher/node,
# K3S_DATA_DIR (only /var/lib/rancher/k3s or /var/lib/longhorn/k3s, exactly; must agree with data-dir in
# config.yaml), /var/lib/kubelet and /var/lib/cni (only with --wipe-kubelet), /run/k3s, /run/netns/cni-*, links flannel.1 cni0 flannel-v6.1 kube-ipvs0 (+ their
# cni0 ports), iptables rules naming KUBE- CNI- cali: flannel (and, in cilium-cleanup only: cilium),
# /etc/cni/net.d/*cilium*, cilium_* links, /sys/fs/bpf/tc, /sys/fs/bpf/cilium, the cgroup2 mount at
# /run/cilium/cgroupv2, and with --remove-binary /usr/local/bin/{k3s,kubectl,crictl,ctr}.
# NEVER /var/lib/longhorn or /opt/local-path-provisioner (a data dir at or above them is refused;
# a data dir below /var/lib/longhorn, e.g. /var/lib/longhorn/k3s, is allowed and only that subtree goes).
#
# Test seams (tests/test_gt_k3s_teardown.py): ROOT prefixes every file path; SYSTEMCTL IP IPTABLES_SAVE
# IPTABLES_RESTORE IP6TABLES_SAVE IP6TABLES_RESTORE UMOUNT KILL PS SS HOSTNAME_BIN name the commands.
# Parts adapted from upstream k3s install.sh (create_killall / create_uninstall): marked [killall]
# and [uninstall].

set -u

ROOT=${ROOT:-}
SYSTEMCTL=${SYSTEMCTL:-systemctl}
IP=${IP:-ip}
IPTABLES_SAVE=${IPTABLES_SAVE:-iptables-save}
IPTABLES_RESTORE=${IPTABLES_RESTORE:-iptables-restore}
IP6TABLES_SAVE=${IP6TABLES_SAVE:-ip6tables-save}
IP6TABLES_RESTORE=${IP6TABLES_RESTORE:-ip6tables-restore}
UMOUNT=${UMOUNT:-umount}
KILL=${KILL:-kill}
PS=${PS:-ps}
SS=${SS:-ss}
HOSTNAME_BIN=${HOSTNAME_BIN:-hostname}
GT_DATA_DIR_ALLOW=${GT_DATA_DIR_ALLOW:-/var/lib/rancher/k3s /var/lib/longhorn/k3s}

CONFIG="$ROOT/etc/rancher/k3s/config.yaml"
MOUNTS="$ROOT/proc/self/mounts"
UNITS="k3s k3s-agent"

die() { printf 'gt-k3s-teardown: %s\n' "$*" >&2; exit 2; }
say() { printf '%s\n' "$*"; }

# ---- arguments ---------------------------------------------------------------------------------
[ $# -ge 1 ] || die "usage: $0 check|kill|uninstall|cilium-cleanup [--yes-node HOST] [flags]"
MODE=$1; shift
YES_NODE=; ALLOW_INIT=0; REMOVED_MEMBER=0; REMOVE_BIN=0; WIPE_KUBELET=0; WIPE_STORAGE=0
while [ $# -gt 0 ]; do
  case $1 in
    --yes-node) [ $# -ge 2 ] || die "--yes-node needs a hostname"; YES_NODE=$2; shift ;;
    --allow-cluster-init-host) ALLOW_INIT=1 ;;
    --i-removed-the-member) REMOVED_MEMBER=1 ;;
    --remove-binary) REMOVE_BIN=1 ;;
    --wipe-kubelet) WIPE_KUBELET=1 ;;
    --wipe-local-storage) WIPE_STORAGE=1 ;;
    *) die "unknown argument: $1" ;;
  esac
  shift
done
case $MODE in check|kill|uninstall|cilium-cleanup) ;; *) die "unknown mode: $MODE" ;; esac

# data dir: env, else data-dir from config.yaml, else the default; env and config must agree
CFG_DIR=$(sed -n 's/^data-dir:[[:space:]]*//p' "$CONFIG" 2>/dev/null | head -n 1 | tr -d '"'"'"' ')
if [ -z "${K3S_DATA_DIR:-}" ]; then
  K3S_DATA_DIR=${CFG_DIR:-/var/lib/rancher/k3s}
fi
DATA="$ROOT$K3S_DATA_DIR"

# ---- helpers ------------------------------------------------------------------------------------
# Refuse any data dir but the allowlisted exact paths. Pure string tests first, then symlinks; all
# before anything is touched.
check_data_dir() {
  case $K3S_DATA_DIR in /*) ;; *) die "K3S_DATA_DIR must be absolute: $K3S_DATA_DIR" ;; esac
  case $K3S_DATA_DIR in
    */./*|*/.|*/../*|*/..|*//*|*/) die "K3S_DATA_DIR must be normalised (no . .. // or trailing /): $K3S_DATA_DIR" ;;
  esac
  _ok=0
  for _a in $GT_DATA_DIR_ALLOW; do [ "$K3S_DATA_DIR" = "$_a" ] && _ok=1; done
  [ "$_ok" = 1 ] || die "K3S_DATA_DIR $K3S_DATA_DIR is not one of: $GT_DATA_DIR_ALLOW"
  if [ -n "$CFG_DIR" ] && [ "$CFG_DIR" != "$K3S_DATA_DIR" ]; then
    die "data-dir in $CONFIG ($CFG_DIR) differs from K3S_DATA_DIR ($K3S_DATA_DIR)"
  fi
  if command -v realpath >/dev/null 2>&1; then
    _want=$(realpath -m "${ROOT:-/}")
    [ "$_want" = / ] && _want=
    _got=$(realpath -m "$DATA")
    [ "$_got" = "$_want$K3S_DATA_DIR" ] || die "$K3S_DATA_DIR resolves elsewhere through a symlink ($_got)"
  fi
}

# mount points at or under PATH, anchored on a path boundary (/run/k3s does not match /run/k3s-x),
# deepest first. A PATH ending in "-" (/run/netns/cni-) is a plain name prefix.
mounts_under() {
  [ -r "$MOUNTS" ] || return 0
  awk -v p="${1%/}" 'substr(p, length(p)) == "-" ? index($2, p) == 1 : ($2 == p || index($2, p "/") == 1) { print $2 }' "$MOUNTS" | sort -r
}

# is PATH itself a mount point?
is_mountpoint() { [ -r "$MOUNTS" ] && awk -v p="$1" '$2 == p { f = 1 } END { exit !f }' "$MOUNTS"; }

# process names (comm, never command lines: those contain our own arguments and wrapper arguments) matching
# ERE, excluding this script and its ancestors. Prints "pid name".
procs_named() {
  _tree=$("$PS" -e -o pid= -o ppid= 2>/dev/null)
  "$PS" -e -o pid= -o comm= 2>/dev/null | awk -v re="$1" -v self="$$" -v tree="$_tree" '
    BEGIN {
      n = split(tree, L, "\n")
      for (i = 1; i <= n; i++) { split(L[i], f, " "); par[f[1]] = f[2] }
      for (p = self; p > 1 && !(p in skip); p = par[p]) skip[p] = 1
    }
    !($1 in skip) && $2 ~ re { print $1, $2 }'
}

# [killall] do_unmount_and_remove: unmount (repeatedly, bounded: a mount point can be stacked or listed
# twice), re-read the mount table, and only if nothing is left under PREFIX remove the mount points.
# Never rm -rf --one-file-system through a mount: if anything stays mounted the whole script stops.
do_unmount_and_remove() {
  _list=$(mounts_under "$1")
  [ -n "$_list" ] || return 0
  _n=0
  while [ -n "$(mounts_under "$1")" ] && [ "$_n" -lt 10 ]; do
    mounts_under "$1" | while IFS= read -r _m; do
      say "unmount $_m"
      "$UMOUNT" "$_m"
    done
    _n=$((_n + 1))
  done
  [ -z "$(mounts_under "$1")" ] || die "still mounted under $1, removing nothing"
  printf '%s\n' "$_list" | sort -u | while IFS= read -r _m; do rm -rf --one-file-system "$ROOT$_m"; done
}

# [killall] getshims: pids of containerd shims that belong to this data dir
getshims() {
  "$PS" -e -o pid= -o args= | awk -v d="$K3S_DATA_DIR" 'index($0, d "/data/") && /containerd-shim/ { print $1 }'
}
# [killall] pschildren / pstree / killtree: a pid and all of its descendants
pschildren() { "$PS" -e -o ppid= -o pid= | awk -v p="$1" '$1 == p { print $2 }'; }
pstree() {
  for _pid in "$@"; do
    echo "$_pid"
    for _child in $(pschildren "$_pid"); do pstree "$_child"; done
  done
}
killtree() {
  [ $# -gt 0 ] || return 0
  # shellcheck disable=SC2046  # pids are plain integers
  "$KILL" -9 $(pstree "$@" | sort -u)
}

# [killall] remove_interfaces: ports of cni0, then the links k3s/flannel created
remove_interfaces() {
  "$IP" link show 2>/dev/null | grep 'master cni0' | while read -r _ _iface _; do
    _iface=${_iface%%@*}
    "$IP" link delete "$_iface"
  done
  for _l in cni0 flannel.1 flannel-v6.1 kube-ipvs0; do
    "$IP" link show "$_l" >/dev/null 2>&1 && "$IP" link delete "$_l"
  done
  return 0
}

# [killall] iptables-save | grep -v ... | iptables-restore. Skipped when the dump is empty or fails, so
# a broken iptables can never turn into "restore nothing".
filter_rules() { # SAVE RESTORE EXTENDED-REGEX-OF-LINES-TO-DROP
  _dump=$("$1" 2>/dev/null) || return 0
  [ -n "$_dump" ] || return 0
  printf '%s\n' "$_dump" | grep -Ev -- "$3" | "$2"
}

stop_units() { # [killall] stop every k3s unit that has a unit file
  for _u in $UNITS; do
    [ -s "$ROOT/etc/systemd/system/$_u.service" ] && { say "stop $_u"; "$SYSTEMCTL" stop "$_u"; }
  done
  return 0
}

# ---- modes --------------------------------------------------------------------------------------
do_kill() {
  stop_units
  # shellcheck disable=SC2046  # pids are plain integers
  killtree $(getshims)
  do_unmount_and_remove /run/k3s
  do_unmount_and_remove /var/lib/kubelet/pods
  do_unmount_and_remove /var/lib/kubelet/plugins
  do_unmount_and_remove /run/netns/cni-
  # [killall] delete the CNI network namespaces
  "$IP" netns show 2>/dev/null | awk '/cni-/ { print $1 }' | while read -r _ns; do "$IP" netns delete "$_ns"; done
  remove_interfaces
  [ "$WIPE_KUBELET" = 1 ] && rm -rf --one-file-system "$ROOT/var/lib/cni"
  filter_rules "$IPTABLES_SAVE" "$IPTABLES_RESTORE" 'KUBE-|CNI-|cali:|flannel'
  filter_rules "$IP6TABLES_SAVE" "$IP6TABLES_RESTORE" 'KUBE-|CNI-|cali:|flannel'
  return 0
}

do_uninstall() {
  do_kill
  # The data dir itself must not be a mount point, and nothing may stay mounted below it (or below
  # /var/lib/kubelet when that is to go): do_unmount_and_remove stops the script otherwise.
  do_unmount_and_remove "$K3S_DATA_DIR/"
  [ "$WIPE_KUBELET" = 1 ] && do_unmount_and_remove /var/lib/kubelet/
  # [uninstall] disable and remove the units
  for _u in $UNITS; do
    if [ -e "$ROOT/etc/systemd/system/$_u.service" ]; then
      "$SYSTEMCTL" disable "$_u"
      "$SYSTEMCTL" reset-failed "$_u" 2>/dev/null
      rm -f "$ROOT/etc/systemd/system/$_u.service"
    fi
  done
  "$SYSTEMCTL" daemon-reload
  # [uninstall] config, token, node password, data dir (rm -rf --one-file-system only after the mount re-check above)
  rm -rf --one-file-system "$ROOT/etc/rancher/k3s" "$ROOT/etc/rancher/node" "$DATA"
  if [ "$WIPE_KUBELET" = 1 ]; then rm -rf --one-file-system "$ROOT/var/lib/kubelet" "$ROOT/var/lib/cni"; fi
  if [ "$REMOVE_BIN" = 1 ]; then
    for _b in kubectl crictl ctr; do
      [ -L "$ROOT/usr/local/bin/$_b" ] && rm -f "$ROOT/usr/local/bin/$_b"
    done
    rm -f "$ROOT/usr/local/bin/k3s"
  fi
  return 0
}

# active, or on its way in or out: treat as running
unit_busy() {
  case $("$SYSTEMCTL" is-active "$1" 2>/dev/null) in active|activating|deactivating|reloading) return 0 ;; esac
  return 1
}

cilium_mounts() { mounts_under /run/cilium/cgroupv2; }

do_cilium_cleanup() {
  for _s in kubelet containerd; do
    unit_busy "$_s" && die "$_s is still active (or changing state); stop and disable it first"
  done
  # Old shims or Cilium processes still running: deleting links and BPF under them is not safe.
  _left=$(procs_named '^(cilium-agent|cilium-envoy|containerd-shim)')
  [ -z "$_left" ] || die "containerd-shim or cilium processes still running; reboot the node instead (the primary path), then rerun check"
  # cilium-cni config, so nothing picks Cilium up again
  for _f in "$ROOT"/etc/cni/net.d/*cilium*; do [ -e "$_f" ] && { say "remove $_f"; rm -f "$_f"; }; done
  # links: deleting one end of the cilium_host/cilium_net veth pair removes both (second delete may fail)
  "$IP" -br link 2>/dev/null | awk '$1 ~ /^cilium_/ { n = $1; sub(/@.*/, "", n); print n }' | while read -r _l; do
    "$IP" link delete "$_l" 2>/dev/null
  done
  # drop every iptables line naming cilium (chains, jumps), as Cilium's own cleanup docs do
  filter_rules "$IPTABLES_SAVE" "$IPTABLES_RESTORE" '[Cc][Ii][Ll][Ii][Uu][Mm]'
  filter_rules "$IP6TABLES_SAVE" "$IP6TABLES_RESTORE" '[Cc][Ii][Ll][Ii][Uu][Mm]'
  # pinned BPF (unlinking a pin detaches its program/link)
  rm -rf --one-file-system "$ROOT/sys/fs/bpf/tc" "$ROOT/sys/fs/bpf/cilium"
  # cgroup2 mount only if it is Cilium's own
  do_unmount_and_remove /run/cilium/cgroupv2
  return 0
}

REMAIN=0
found() { say "PRESENT: $*"; REMAIN=$((REMAIN + 1)); }
do_check() {
  for _u in $UNITS; do
    [ -e "$ROOT/etc/systemd/system/$_u.service" ] && found "unit file $_u.service"
    unit_busy "$_u" && found "unit $_u is active"
  done
  for _s in kubelet containerd; do
    unit_busy "$_s" && found "unit $_s is active"
  done
  for _p in "$K3S_DATA_DIR" /etc/rancher/node /etc/rancher/k3s; do
    [ -e "$ROOT$_p" ] && found "path $_p"
  done
  for _p in /var/lib/kubelet /var/lib/cni; do
    [ -e "$ROOT$_p" ] && say "info: $_p exists (kept unless uninstall --wipe-kubelet; not counted)"
  done
  [ -e "$DATA/agent/pod-manifests/kube-vip.yaml" ] && found "kube-vip static pod manifest $K3S_DATA_DIR/agent/pod-manifests/kube-vip.yaml"
  _procs=$(procs_named '^(cilium-agent|cilium-envoy|containerd-shim|k3s)')
  [ -z "$_procs" ] || found "processes: $(printf '%s' "$_procs" | tr '\n' ';')"
  _links=$("$IP" -br link 2>/dev/null | awk '{ n = $1; sub(/@.*/, "", n) } n == "flannel.1" || n == "cni0" || n ~ /^cilium_/ { printf "%s ", n }')
  [ -z "$_links" ] || found "interfaces: $_links"
  "$SS" -lun 2>/dev/null | grep -q ':8472[[:space:]]' && found "listener on udp 8472"
  for _f in "$ROOT"/etc/cni/net.d/*cilium*; do [ -e "$_f" ] && found "cilium cni config ${_f#"$ROOT"}"; done
  for _d in /sys/fs/bpf/tc /sys/fs/bpf/cilium; do [ -e "$ROOT$_d" ] && found "pinned BPF $_d"; done
  [ -z "$(cilium_mounts)" ] || found "cilium cgroup2 mount /run/cilium/cgroupv2"
  { "$IPTABLES_SAVE" 2>/dev/null | grep -q 'CILIUM_'; } && found "iptables CILIUM_* rules"
  if [ "$REMAIN" -eq 0 ]; then say "clean: nothing left"; return 0; fi
  say "$REMAIN item(s) remain"
  return 1
}

# ---- gate ---------------------------------------------------------------------------------------
if [ "$MODE" = check ]; then do_check; exit $?; fi

[ -n "$YES_NODE" ] || die "$MODE needs --yes-node <hostname>"
_me=$("$HOSTNAME_BIN" -s)
[ "$YES_NODE" = "$_me" ] || die "--yes-node $YES_NODE does not match this host ($_me)"
# every mount guard below reads the mount table; without it they would all pass and rm could cross a mount
[ -r "$MOUNTS" ] || die "cannot read $MOUNTS; refusing (the mount checks depend on it)"
if [ "$MODE" != cilium-cleanup ]; then check_data_dir; fi

if [ "$MODE" != cilium-cleanup ] && [ -f "$CONFIG" ] && grep -Eq '^cluster-init:[[:space:]]*"?true' "$CONFIG" \
  && [ "$ALLOW_INIT" != 1 ]; then
  die "$CONFIG has cluster-init: true; pass --allow-cluster-init-host if you really mean this host"
fi

if [ "$MODE" != cilium-cleanup ]; then
  for _p in "$K3S_DATA_DIR" $([ "$WIPE_KUBELET" = 1 ] && echo /var/lib/kubelet /var/lib/cni); do
    if is_mountpoint "$_p"; then die "$_p is itself a mount point; refusing (unmount it deliberately first)"; fi
  done
fi

if [ "$MODE" = uninstall ] && [ -d "$DATA/server/db/etcd" ] && [ "$REMOVED_MEMBER" != 1 ]; then
  # The script cannot see the cluster. The attendant runs these from ANOTHER server first.
  cat >&2 <<MSG
gt-k3s-teardown: $_me is an etcd member (found $K3S_DATA_DIR/server/db/etcd). Wiping it before it is
removed from the cluster breaks quorum math (a 3-member cluster would drop to 2 voters, a 4-member
one to 3). From another server, first run, and expect all of the following:
  kubectl delete node $_me                                   # removes the etcd member too
  kubectl get node $_me                                      # NotFound
  kubectl get nodes -l node-role.kubernetes.io/etcd=true     # at least 3 Ready servers, not $_me
and on each remaining server (the etcd metrics listener is loopback-only):
  curl -s 127.0.0.1:2381/metrics | grep etcd_server_is_learner   # 0 = voter, on every remaining server
Then rerun with --i-removed-the-member.
MSG
  exit 2
fi

if [ "$MODE" = uninstall ] && [ "$WIPE_STORAGE" != 1 ] && [ -d "$DATA/storage" ] \
  && [ -n "$(ls -A "$DATA/storage" 2>/dev/null)" ]; then
  say "gt-k3s-teardown: $K3S_DATA_DIR/storage holds local-path volumes (names only):" >&2
  ls -A "$DATA/storage" >&2
  die "refusing to delete them; copy or drain them first, then pass --wipe-local-storage"
fi

# k3s runs its own kubelet and containerd, never these units: active ones belong to the old cluster (a Pi 5
# before 4.4), whose pod mounts and KUBE- rules kill would tear out from under it
if [ "$MODE" != cilium-cleanup ]; then
  for _s in kubelet containerd; do
    unit_busy "$_s" && die "$_s.service is active (the old cluster's, or the distro unit restarted beside k3s); refusing. On a k3s node: systemctl disable --now $_s, then rerun"
  done
fi

case $MODE in
  kill) do_kill ;;
  uninstall) do_uninstall ;;
  cilium-cleanup) do_cilium_cleanup ;;
esac
say "$MODE done on $_me; run '$0 check' to see what is left"
