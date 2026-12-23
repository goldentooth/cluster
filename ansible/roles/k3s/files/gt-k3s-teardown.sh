#!/bin/sh
# gt-k3s-teardown.sh: tested teardown for k3s nodes installed by roles/k3s (binary only, no install
# script, so upstream's k3s-killall.sh / k3s-uninstall.sh do not exist on the nodes).
#
# Usage: gt-k3s-teardown.sh MODE [--yes-node HOST] [flags]
#   check            read-only; lists what is still present (k3s and old-Cilium leftovers); exit 1 if any
#   kill             stop the unit, kill shims and pods, unmount, delete CNI links and rules
#   uninstall        kill + remove data dir, config, token, node password, unit files
#   cilium-cleanup   remove old Cilium leftovers (Pi 5s that ran the old cluster)
# Flags: --yes-node HOST (required except for check; must equal `hostname -s`),
#        --allow-cluster-init-host, --i-removed-the-member, --remove-binary
#
# TOUCHES ONLY: the unit files k3s.service / k3s-agent.service, /etc/rancher/k3s, /etc/rancher/node,
# K3S_DATA_DIR (default /var/lib/rancher/k3s, or data-dir from config.yaml), /var/lib/kubelet,
# /var/lib/cni, /run/k3s, /run/netns/cni-*, links flannel.1 cni0 flannel-v6.1 kube-ipvs0 (+ their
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

CONFIG="$ROOT/etc/rancher/k3s/config.yaml"
MOUNTS="$ROOT/proc/self/mounts"
UNITS="k3s k3s-agent"

die() { printf 'gt-k3s-teardown: %s\n' "$*" >&2; exit 2; }
say() { printf '%s\n' "$*"; }

# ---- arguments ---------------------------------------------------------------------------------
[ $# -ge 1 ] || die "usage: $0 check|kill|uninstall|cilium-cleanup [--yes-node HOST] [flags]"
MODE=$1; shift
YES_NODE=; ALLOW_INIT=0; REMOVED_MEMBER=0; REMOVE_BIN=0
while [ $# -gt 0 ]; do
  case $1 in
    --yes-node) [ $# -ge 2 ] || die "--yes-node needs a hostname"; YES_NODE=$2; shift ;;
    --allow-cluster-init-host) ALLOW_INIT=1 ;;
    --i-removed-the-member) REMOVED_MEMBER=1 ;;
    --remove-binary) REMOVE_BIN=1 ;;
    *) die "unknown argument: $1" ;;
  esac
  shift
done
case $MODE in check|kill|uninstall|cilium-cleanup) ;; *) die "unknown mode: $MODE" ;; esac

# data dir: env, else data-dir from config.yaml, else the default
if [ -z "${K3S_DATA_DIR:-}" ]; then
  K3S_DATA_DIR=$(sed -n 's/^data-dir:[[:space:]]*//p' "$CONFIG" 2>/dev/null | head -n 1 | tr -d '"'"'"' ')
  K3S_DATA_DIR=${K3S_DATA_DIR:-/var/lib/rancher/k3s}
fi
DATA="$ROOT$K3S_DATA_DIR"

# ---- helpers ------------------------------------------------------------------------------------
# Refuse a data dir that could swallow something else. Pure string tests, before anything is touched.
check_data_dir() {
  case $K3S_DATA_DIR in /*) ;; *) die "K3S_DATA_DIR must be absolute: $K3S_DATA_DIR" ;; esac
  case $K3S_DATA_DIR in *..*|*//*|*/) die "K3S_DATA_DIR must be normalised: $K3S_DATA_DIR" ;; esac
  case $K3S_DATA_DIR in
    /usr/*|/bin/*|/sbin/*|/lib/*|/boot/*|/etc/*|/proc/*|/sys/*|/dev/*|/home/*|/root/*) die "refusing system data dir $K3S_DATA_DIR" ;;
  esac
  _slashes=$(printf '%s' "$K3S_DATA_DIR" | tr -cd / | wc -c)
  [ "$_slashes" -ge 3 ] || die "refusing shallow data dir $K3S_DATA_DIR"
  for _p in /var/lib/longhorn /opt/local-path-provisioner; do
    case "$_p/" in "$K3S_DATA_DIR"/*) die "data dir $K3S_DATA_DIR is or contains $_p" ;; esac
    case $_p in /var/lib/longhorn) : ;; *) case "$K3S_DATA_DIR/" in "$_p"/*) die "data dir $K3S_DATA_DIR is inside $_p" ;; esac ;; esac
  done
}

# mount points at or under PREFIX (a path ending in / matches only below), deepest first
mounts_under() {
  [ -r "$MOUNTS" ] || return 0
  awk -v p="$1" '$2 == p || index($2, p) == 1 { print $2 }' "$MOUNTS" | sort -r
}

# [killall] do_unmount_and_remove: unmount, then remove the (now empty) mount point
do_unmount_and_remove() {
  mounts_under "$1" | while IFS= read -r _m; do
    say "unmount $_m"
    "$UMOUNT" "$_m" && rm -rf "${ROOT:?}$_m"
  done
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
  rm -rf "${ROOT:?}/var/lib/cni"
  filter_rules "$IPTABLES_SAVE" "$IPTABLES_RESTORE" 'KUBE-|CNI-|cali:|flannel'
  filter_rules "$IP6TABLES_SAVE" "$IP6TABLES_RESTORE" 'KUBE-|CNI-|cali:|flannel'
  return 0
}

do_uninstall() {
  do_kill
  # Whatever still sits on the paths we are about to rm -rf would be deleted THROUGH the mount.
  do_unmount_and_remove "$K3S_DATA_DIR/"
  do_unmount_and_remove /var/lib/kubelet/
  for _p in "$K3S_DATA_DIR/" /var/lib/kubelet/; do
    [ -z "$(mounts_under "$_p")" ] || die "still mounted under $_p, not removing anything further"
  done
  # [uninstall] disable and remove the units
  for _u in $UNITS; do
    if [ -e "$ROOT/etc/systemd/system/$_u.service" ]; then
      "$SYSTEMCTL" disable "$_u"
      "$SYSTEMCTL" reset-failed "$_u" 2>/dev/null
      rm -f "${ROOT:?}/etc/systemd/system/$_u.service"
    fi
  done
  "$SYSTEMCTL" daemon-reload
  # [uninstall] config, token, node password, kubelet, data dir
  rm -rf "${ROOT:?}/etc/rancher/k3s" "${ROOT:?}/etc/rancher/node" "${ROOT:?}/var/lib/kubelet" "${DATA:?}"
  if [ "$REMOVE_BIN" = 1 ]; then
    for _b in kubectl crictl ctr; do
      [ -L "$ROOT/usr/local/bin/$_b" ] && rm -f "${ROOT:?}/usr/local/bin/$_b"
    done
    rm -f "${ROOT:?}/usr/local/bin/k3s"
  fi
  return 0
}

cilium_mounts() { mounts_under /run/cilium/cgroupv2; }

do_cilium_cleanup() {
  for _s in kubelet containerd; do
    [ "$("$SYSTEMCTL" is-active "$_s" 2>/dev/null)" = active ] && die "$_s is still active; stop and disable it first"
  done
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
  rm -rf "${ROOT:?}/sys/fs/bpf/tc" "${ROOT:?}/sys/fs/bpf/cilium"
  # cgroup2 mount only if it is Cilium's own
  do_unmount_and_remove /run/cilium/cgroupv2
  return 0
}

REMAIN=0
found() { say "PRESENT: $*"; REMAIN=$((REMAIN + 1)); }
do_check() {
  for _u in $UNITS; do
    [ -e "$ROOT/etc/systemd/system/$_u.service" ] && found "unit file $_u.service"
    [ "$("$SYSTEMCTL" is-active "$_u" 2>/dev/null)" = active ] && found "unit $_u is active"
  done
  for _p in "$K3S_DATA_DIR" /etc/rancher/node /etc/rancher/k3s /var/lib/kubelet /var/lib/cni; do
    [ -e "$ROOT$_p" ] && found "path $_p"
  done
  [ -e "$DATA/agent/pod-manifests/kube-vip.yaml" ] && found "kube-vip static pod manifest $K3S_DATA_DIR/agent/pod-manifests/kube-vip.yaml"
  _procs=$("$PS" -e -o pid= -o args= 2>/dev/null | awk '/[c]ontainerd-shim/ || /\/usr\/local\/bin\/[k]3s/ { print }')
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
check_data_dir

if [ "$MODE" != cilium-cleanup ] && [ -f "$CONFIG" ] && grep -Eq '^cluster-init:[[:space:]]*"?true' "$CONFIG" \
  && [ "$ALLOW_INIT" != 1 ]; then
  die "$CONFIG has cluster-init: true; pass --allow-cluster-init-host if you really mean this host"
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
  curl -s http://<each remaining server>:2381/health         # {"health":"true"} on each
Then rerun with --i-removed-the-member.
MSG
  exit 2
fi

case $MODE in
  kill) do_kill ;;
  uninstall) do_uninstall ;;
  cilium-cleanup) do_cilium_cleanup ;;
esac
say "$MODE done on $_me; run '$0 check' to see what is left"
