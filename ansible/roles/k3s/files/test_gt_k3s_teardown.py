"""Tests for gt-k3s-teardown.sh with ROOT=tmp dir and recording shims. Run: python3 -m pytest this file."""
import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(os.environ.get("GT_SCRIPT") or Path(__file__).with_name("gt-k3s-teardown.sh"))

SHIMS = {
    "systemctl": '''
echo "systemctl $*" >> "$LOG"
if [ "$1" = is-active ]; then cat "$STATE/active_$2" 2>/dev/null || echo inactive; fi
exit 0''',
    "ip": '''
echo "ip $*" >> "$LOG"
case "$*" in
  "-br link") cat "$STATE/links" 2>/dev/null ;;
  "link show") cat "$STATE/links_full" 2>/dev/null ;;
  "link show "*) grep -q "^$3[ @]" "$STATE/links" 2>/dev/null || exit 1 ;;
  "link delete "*) [ -f "$STATE/links" ] && sed -i "/^$3[ @]/d" "$STATE/links" ;;
  "netns show") cat "$STATE/netns" 2>/dev/null ;;
esac
exit 0''',
    "iptables-save": 'echo "iptables-save" >> "$LOG"; cat "$STATE/ipt" 2>/dev/null; exit 0',
    "iptables-restore": 'echo "iptables-restore" >> "$LOG"; cat > "$STATE/ipt_restored"',
    "ip6tables-save": 'echo "ip6tables-save" >> "$LOG"; exit 0',
    "ip6tables-restore": 'echo "ip6tables-restore" >> "$LOG"; cat >/dev/null',
    "umount": '''
echo "umount $*" >> "$LOG"
[ -n "${STICKY:-}" ] && exit 0
if [ -n "${STACKED:-}" ]; then  # a stacked mount: one umount peels one layer
  sed -i "0,\\#^[^ ]* $1 #{\\#^[^ ]* $1 #d}" "$ROOT/proc/self/mounts"; exit 0
fi
sed -i "\\#^[^ ]* $1 #d" "$ROOT/proc/self/mounts"; exit 0''',
    "kill": 'echo "kill $*" >> "$LOG"',
    "ps": '''
case "$*" in
  *comm*) cat "$STATE/ps_comm" 2>/dev/null ;;
  *"-o pid= -o ppid="*) cat "$STATE/ps_tree" 2>/dev/null ;;
  *ppid*) cat "$STATE/ps_ppid" 2>/dev/null ;;
  *) cat "$STATE/ps_args" 2>/dev/null ;;
esac
exit 0''',
    "ss": 'cat "$STATE/ss" 2>/dev/null; exit 0',
    "hostname": 'echo node1',
}

NAMES = {
    "SYSTEMCTL": "systemctl", "IP": "ip", "IPTABLES_SAVE": "iptables-save",
    "IPTABLES_RESTORE": "iptables-restore", "IP6TABLES_SAVE": "ip6tables-save",
    "IP6TABLES_RESTORE": "ip6tables-restore", "UMOUNT": "umount", "KILL": "kill",
    "PS": "ps", "SS": "ss", "HOSTNAME_BIN": "hostname",
}


class Node:
    def __init__(self, tmp):
        self.root = tmp / "root"
        self.state = tmp / "state"
        self.bin = tmp / "bin"
        for d in (self.root, self.state, self.bin):
            d.mkdir()
        for name, body in SHIMS.items():
            p = self.bin / name
            p.write_text("#!/bin/sh\n" + body + "\n")
            p.chmod(0o755)
        self.log = tmp / "log"
        self.log.write_text("")
        (self.root / "proc/self").mkdir(parents=True)
        (self.root / "proc/self/mounts").write_text("")

    def f(self, rel, text="x"):
        p = self.root / rel.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p

    def d(self, rel):
        p = self.root / rel.lstrip("/")
        p.mkdir(parents=True, exist_ok=True)
        return p

    def mounts(self, *lines):
        (self.root / "proc/self/mounts").write_text("".join(f"{l}\n" for l in lines))

    def st(self, name, text):
        (self.state / name).write_text(text)

    def calls(self):
        return self.log.read_text().splitlines()

    def run(self, *args, env=None):
        e = {"PATH": "/usr/bin:/bin", "ROOT": str(self.root), "LOG": str(self.log),
             "STATE": str(self.state)}
        e.update({k: str(self.bin / v) for k, v in NAMES.items()})
        e.update(env or {})
        return subprocess.run(["sh", str(SCRIPT), *args], env=e, capture_output=True, text=True)

    def tree(self):
        return sorted(str(p.relative_to(self.root)) for p in self.root.rglob("*") if p.name != "mounts")


@pytest.fixture
def node(tmp_path):
    return Node(tmp_path)


def server(n, init=False):
    """A k3s server as the role lays it out, plus decoys that must survive."""
    n.f("/etc/systemd/system/k3s.service")
    n.f("/etc/rancher/k3s/config.yaml", "cluster-init: true\n" if init else "server: https://10.4.0.6:6443\n")
    n.f("/etc/rancher/k3s/token")
    n.f("/etc/rancher/node/password")
    n.f("/var/lib/rancher/k3s/server/db/etcd/member")
    n.f("/var/lib/rancher/k3s/agent/pod-manifests/kube-vip.yaml")
    n.f("/var/lib/kubelet/pods/p")
    n.f("/var/lib/cni/x")
    decoys(n)


def decoys(n):
    n.f("/var/lib/longhorn/replicas/data", "precious")
    n.f("/opt/local-path-provisioner/pvc/data", "precious")
    n.f("/etc/rancher/keepme/file")  # sibling of the listed /etc/rancher/* paths
    n.f("/usr/local/bin/k3s", "bin")


def intact(n):
    assert (n.root / "var/lib/longhorn/replicas/data").read_text() == "precious"
    assert (n.root / "opt/local-path-provisioner/pvc/data").read_text() == "precious"
    assert (n.root / "etc/rancher/keepme/file").exists()


# ---- refusals ---------------------------------------------------------------------------------
def test_no_mode_and_bad_mode(node):
    assert node.run().returncode == 2
    assert node.run("explode").returncode == 2


def test_needs_yes_node(node):
    server(node)
    r = node.run("kill")
    assert r.returncode == 2 and "--yes-node" in r.stderr
    assert node.calls() == []


def test_wrong_hostname(node):
    server(node)
    for mode in ("kill", "uninstall", "cilium-cleanup"):
        r = node.run(mode, "--yes-node", "node2")
        assert r.returncode == 2 and "does not match" in r.stderr
    assert node.calls() == []
    assert (node.root / "var/lib/rancher/k3s").exists()


def test_cluster_init_refused_without_flag(node):
    server(node, init=True)
    for mode in ("kill", "uninstall"):
        r = node.run(mode, "--yes-node", "node1", "--i-removed-the-member")
        assert r.returncode == 2 and "cluster-init" in r.stderr
    assert node.calls() == []
    r = node.run("kill", "--yes-node", "node1", "--allow-cluster-init-host")
    assert r.returncode == 0
    assert "systemctl stop k3s" in node.calls()


def test_server_wipe_needs_member_flag_and_prints_check(node):
    server(node)
    r = node.run("uninstall", "--yes-node", "node1")
    assert r.returncode == 2
    assert "kubectl get node node1" in r.stderr and "kubectl delete node node1" in r.stderr
    assert node.calls() == []  # refused before anything ran
    assert (node.root / "var/lib/rancher/k3s/server/db/etcd/member").exists()


def test_kill_does_not_need_member_flag(node):
    server(node)
    assert node.run("kill", "--yes-node", "node1").returncode == 0


def test_agent_wipe_needs_no_member_flag(node):
    node.f("/etc/systemd/system/k3s-agent.service")
    node.f("/var/lib/rancher/k3s/agent/x")
    assert node.run("uninstall", "--yes-node", "node1").returncode == 0
    assert not (node.root / "var/lib/rancher/k3s").exists()


@pytest.mark.parametrize("bad", [
    "/", "/var", "/var/lib", "/var/lib/longhorn", "/opt/local-path-provisioner",
    "/opt/local-path-provisioner/k3s", "relative/dir/here", "/var/lib/rancher/../longhorn/x",
    "/etc/rancher/k3s", "/var/lib/rancher/k3s/", "/usr/local/k3s",
    "/var/lib/./longhorn", "/var/lib/longhorn/object_store", "/var/lib/longhorn/k3s/../replicas",
    "/var/lib//longhorn/k3s", "/var/lib/longhorn/k3s/."])
def test_dangerous_data_dir_refused(node, bad):
    server(node)
    r = node.run("uninstall", "--yes-node", "node1", "--i-removed-the-member", env={"K3S_DATA_DIR": bad})
    assert r.returncode == 2
    assert node.calls() == []
    intact(node)


# ---- kill -------------------------------------------------------------------------------------
def test_kill_order_and_effects(node):
    server(node)
    node.mounts("tmpfs /run/k3s/containerd/x tmpfs rw 0 0",
                "tmpfs /var/lib/kubelet/pods/p/vol tmpfs rw 0 0",
                "/dev/x /var/lib/longhorn rw 0 0",
                "nsfs /run/netns/cni-abc nsfs rw 0 0")
    node.f("/run/k3s/containerd/x/f")
    node.st("ps_args", "  200 /var/lib/rancher/k3s/data/abc/bin/containerd-shim-runc-v2 -namespace k8s.io\n"
                       "  300 /usr/local/bin/k3s server\n  400 sshd\n")
    node.st("ps_ppid", "1 200\n200 201\n201 202\n1 400\n")
    node.st("links", "lo UNKNOWN\neth0 UP\ncni0 UP\nflannel.1 UNKNOWN\ncilium_vxlan UNKNOWN\n")
    node.st("links_full", "5: veth1@if4: <UP> master cni0\n6: eth0: <UP>\n")
    node.st("netns", "cni-1234 (id: 0)\n")
    node.st("ipt", "*nat\n:KUBE-SERVICES - [0:0]\n-A INPUT -p tcp -j ACCEPT\n-A FORWARD -j flannel-fwd\n"
                   "-A CNI-x -j ACCEPT\nCOMMIT\n")
    r = node.run("kill", "--yes-node", "node1")
    assert r.returncode == 0, r.stderr
    c = node.calls()

    def idx(s):
        return next(i for i, x in enumerate(c) if x.startswith(s))
    order = [idx("systemctl stop k3s"), idx("kill -9"), idx("umount /run/k3s"),
             idx("umount /var/lib/kubelet/pods"), idx("umount /run/netns/cni-"),
             idx("ip netns delete cni-1234"), idx("ip link delete veth1"), idx("ip link delete cni0"),
             idx("iptables-restore")]
    assert order == sorted(order)
    assert "kill -9 200 201 202" in c  # shim and its children, not sshd or k3s itself
    assert "ip link delete flannel.1" in c
    assert "ip link delete cilium_vxlan" not in c  # kill leaves cilium alone
    assert "umount /var/lib/longhorn" not in c
    assert (node.state / "ipt_restored").read_text() == "*nat\n-A INPUT -p tcp -j ACCEPT\nCOMMIT\n"
    assert (node.root / "var/lib/cni/x").exists()  # kept without --wipe-kubelet
    # kill removes nothing else
    assert (node.root / "var/lib/rancher/k3s/server/db/etcd/member").exists()
    assert (node.root / "etc/rancher/k3s/token").exists()
    assert (node.root / "etc/systemd/system/k3s.service").exists()
    intact(node)


def test_kill_skips_restore_on_empty_dump(node):
    node.f("/etc/systemd/system/k3s.service")
    assert node.run("kill", "--yes-node", "node1").returncode == 0
    assert "iptables-restore" not in node.calls()


# ---- uninstall --------------------------------------------------------------------------------
LISTED = ["etc/rancher/k3s", "etc/rancher/node", "var/lib/rancher/k3s", "etc/systemd/system/k3s.service"]


def test_uninstall_removes_only_listed(node):
    server(node)
    before = node.tree()
    r = node.run("uninstall", "--yes-node", "node1", "--i-removed-the-member")
    assert r.returncode == 0, r.stderr
    assert (node.root / "var/lib/kubelet/pods/p").exists() and (node.root / "var/lib/cni/x").exists()
    after = node.tree()
    gone = set(before) - set(after)
    assert all(any(g == L or g.startswith(L + "/") for L in LISTED) for g in gone), gone
    for L in LISTED:
        assert not (node.root / L).exists()
    assert (node.root / "usr/local/bin/k3s").exists()  # binary stays without --remove-binary
    assert "systemctl disable k3s" in node.calls()
    assert "systemctl daemon-reload" in node.calls()
    intact(node)


def test_uninstall_custom_data_dir_under_longhorn(node):
    server(node)
    node.f("/var/lib/longhorn/k3s/server/db/etcd/m")
    node.f("/var/lib/longhorn/k3s/agent/pod-manifests/kube-vip.yaml")
    r = node.run("uninstall", "--yes-node", "node1", "--i-removed-the-member",
                 env={"K3S_DATA_DIR": "/var/lib/longhorn/k3s"})
    assert r.returncode == 0, r.stderr
    assert not (node.root / "var/lib/longhorn/k3s").exists()
    assert (node.root / "var/lib/rancher/k3s").exists()  # not the configured dir this time
    intact(node)


def test_data_dir_from_config(node):
    node.f("/etc/rancher/k3s/config.yaml", 'data-dir: "/var/lib/longhorn/k3s"\n')
    node.f("/var/lib/longhorn/k3s/agent/x")
    decoys(node)
    assert node.run("uninstall", "--yes-node", "node1").returncode == 0
    assert not (node.root / "var/lib/longhorn/k3s").exists()
    intact(node)


def test_uninstall_refuses_when_mount_remains(node):
    server(node)
    node.mounts("overlay /var/lib/rancher/k3s/data/x/rootfs overlay rw 0 0")
    r = node.run("uninstall", "--yes-node", "node1", "--i-removed-the-member", env={"STICKY": "1"})
    assert r.returncode == 2 and "still mounted" in r.stderr
    assert (node.root / "var/lib/rancher/k3s/server/db/etcd/member").exists()
    assert (node.root / "etc/rancher/k3s/token").exists()


def test_uninstall_unmounts_under_data_dir_first(node):
    server(node)
    node.mounts("overlay /var/lib/rancher/k3s/data/x/rootfs overlay rw 0 0",
                "tmpfs /var/lib/rancher/k3s/data/x/shm tmpfs rw 0 0")
    assert node.run("uninstall", "--yes-node", "node1", "--i-removed-the-member").returncode == 0
    um = [c for c in node.calls() if c.startswith("umount")]
    assert um == ["umount /var/lib/rancher/k3s/data/x/shm", "umount /var/lib/rancher/k3s/data/x/rootfs"]


def test_idempotent_second_run(node):
    server(node)
    args = ("uninstall", "--yes-node", "node1", "--i-removed-the-member")
    assert node.run(*args).returncode == 0
    snap = node.tree()
    r = node.run(*args)
    assert r.returncode == 0, r.stderr
    assert node.tree() == snap
    intact(node)


def test_remove_binary(node):
    server(node)
    for b in ("kubectl", "crictl", "ctr"):
        os.symlink("k3s", node.root / "usr/local/bin" / b)
    node.f("/usr/local/bin/ctr-real-tool", "keep")
    r = node.run("uninstall", "--yes-node", "node1", "--i-removed-the-member", "--remove-binary")
    assert r.returncode == 0, r.stderr
    for b in ("k3s", "kubectl", "crictl", "ctr"):
        assert not (node.root / "usr/local/bin" / b).is_symlink() and not (node.root / "usr/local/bin" / b).exists()
    assert (node.root / "usr/local/bin/ctr-real-tool").exists()
    intact(node)


def test_remove_binary_keeps_non_symlink_kubectl(node):
    node.f("/usr/local/bin/kubectl", "real kubectl")
    node.f("/usr/local/bin/k3s")
    assert node.run("uninstall", "--yes-node", "node1", "--remove-binary").returncode == 0
    assert (node.root / "usr/local/bin/kubectl").exists()
    assert not (node.root / "usr/local/bin/k3s").exists()


# ---- check ------------------------------------------------------------------------------------
def test_check_clean_is_zero_and_readonly(node):
    decoys(node)
    before = node.tree()
    r = node.run("check")
    assert r.returncode == 0 and "clean" in r.stdout
    assert node.tree() == before


def test_check_reports_everything(node):
    server(node)
    node.st("ps_comm", "200 containerd-shim\n")
    node.st("links", "eth0 UP\nflannel.1 UNKNOWN\ncni0 UP\ncilium_host@cilium_net UP\n")
    node.st("ss", "UNCONN 0 0 0.0.0.0:8472 0.0.0.0:*\n")
    node.f("/etc/cni/net.d/05-cilium.conflist")
    node.d("/sys/fs/bpf/tc")
    node.st("ipt", "-A FORWARD -j CILIUM_FORWARD\n")
    before = node.tree()
    r = node.run("check")
    assert r.returncode == 1
    for needle in ("unit file k3s.service", "path /var/lib/rancher/k3s", "kube-vip static pod manifest",
                   "containerd-shim", "flannel.1 cni0 cilium_host", "udp 8472", "05-cilium.conflist",
                   "/sys/fs/bpf/tc", "CILIUM_"):
        assert needle in r.stdout, needle
    assert node.tree() == before
    calls = node.calls()
    assert not any(c.startswith(("kill", "umount", "ip link delete", "iptables-restore")) for c in calls)
    assert not any(c.startswith("systemctl") and "is-active" not in c for c in calls)


def test_check_needs_no_hostname_flag(node):
    assert node.run("check").returncode == 0


def test_check_after_uninstall_is_clean_except_binary(node):
    server(node)
    node.run("uninstall", "--yes-node", "node1", "--i-removed-the-member")
    r = node.run("check")
    assert r.returncode == 0, r.stdout


# ---- cilium-cleanup ---------------------------------------------------------------------------
@pytest.mark.parametrize("unit", ["kubelet", "containerd"])
def test_cilium_cleanup_stops_if_active(node, unit):
    node.f("/etc/cni/net.d/05-cilium.conflist")
    node.st(f"active_{unit}", "active\n")
    r = node.run("cilium-cleanup", "--yes-node", "node1")
    assert r.returncode == 2 and unit in r.stderr
    assert (node.root / "etc/cni/net.d/05-cilium.conflist").exists()
    assert not any(c.startswith(("ip link delete", "iptables-restore")) for c in node.calls())


def test_cilium_cleanup(node):
    decoys(node)
    node.f("/etc/cni/net.d/05-cilium.conflist")
    node.f("/etc/cni/net.d/10-other.conflist")
    node.f("/sys/fs/bpf/tc/globals/cilium_x")
    node.f("/sys/fs/bpf/cilium/socketlb/l")
    node.f("/sys/fs/bpf/other/keep")
    node.st("links", "eth0 UP\ncilium_vxlan UNKNOWN\ncilium_host@cilium_net UP\ncilium_net@cilium_host UP\n")
    node.st("ipt", "*filter\n:CILIUM_FORWARD - [0:0]\n-A FORWARD -m comment --comment \"cilium-feeder: CILIUM_FORWARD\" -j CILIUM_FORWARD\n"
                   "-A INPUT -j ACCEPT\nCOMMIT\n")
    node.mounts("none /run/cilium/cgroupv2 cgroup2 rw 0 0", "cgroup2 /sys/fs/cgroup cgroup2 rw 0 0")
    r = node.run("cilium-cleanup", "--yes-node", "node1")
    assert r.returncode == 0, r.stderr
    c = node.calls()
    assert not (node.root / "etc/cni/net.d/05-cilium.conflist").exists()
    assert (node.root / "etc/cni/net.d/10-other.conflist").exists()
    assert not (node.root / "sys/fs/bpf/tc").exists() and not (node.root / "sys/fs/bpf/cilium").exists()
    assert (node.root / "sys/fs/bpf/other/keep").exists()
    for l in ("cilium_vxlan", "cilium_host", "cilium_net"):
        assert f"ip link delete {l}" in c
    assert "ip link delete eth0" not in c
    assert (node.state / "ipt_restored").read_text() == "*filter\n-A INPUT -j ACCEPT\nCOMMIT\n"
    assert [x for x in c if x.startswith("umount")] == ["umount /run/cilium/cgroupv2"]
    assert not any(x.startswith("systemctl stop") for x in c)
    intact(node)
    (node.state / "ipt").write_text((node.state / "ipt_restored").read_text())  # fake iptables applies the restore
    assert node.run("check").returncode == 0  # nothing of cilium left


def test_cilium_cleanup_ignores_cluster_init_and_checks_hostname(node):
    node.f("/etc/rancher/k3s/config.yaml", "cluster-init: true\n")
    assert node.run("cilium-cleanup", "--yes-node", "node1").returncode == 0
    assert node.run("cilium-cleanup", "--yes-node", "other").returncode == 2


# ---- review fixes -----------------------------------------------------------------------------
def test_allowlist_env_override_and_default(node):
    node.f("/etc/systemd/system/k3s-agent.service")
    node.f("/var/lib/foo/bar/k3s/x")
    r = node.run("uninstall", "--yes-node", "node1", env={"K3S_DATA_DIR": "/var/lib/foo/bar/k3s"})
    assert r.returncode == 2 and "not one of" in r.stderr
    r = node.run("uninstall", "--yes-node", "node1", env={"K3S_DATA_DIR": "/var/lib/foo/bar/k3s",
                                                           "GT_DATA_DIR_ALLOW": "/var/lib/foo/bar/k3s"})
    assert r.returncode == 0, r.stderr
    assert not (node.root / "var/lib/foo/bar/k3s").exists()


def test_symlinked_data_dir_refused(node):
    node.f("/var/lib/longhorn/replicas/data", "precious")
    (node.root / "var/lib/rancher").mkdir(parents=True)
    os.symlink(node.root / "var/lib/longhorn", node.root / "var/lib/rancher/k3s")
    r = node.run("uninstall", "--yes-node", "node1")
    assert r.returncode == 2 and "symlink" in r.stderr
    assert (node.root / "var/lib/longhorn/replicas/data").read_text() == "precious"


def test_stacked_mount_unmounted_until_gone(node):
    node.f("/etc/systemd/system/k3s-agent.service")
    node.f("/var/lib/rancher/k3s/agent/x")
    node.mounts("tmpfs /var/lib/rancher/k3s/data/m tmpfs rw 0 0", "tmpfs /var/lib/rancher/k3s/data/m tmpfs rw 0 0")
    r = node.run("uninstall", "--yes-node", "node1", env={"STACKED": "1"})
    assert r.returncode == 0, r.stderr
    assert [c for c in node.calls() if c.startswith("umount")].count("umount /var/lib/rancher/k3s/data/m") >= 2
    assert not (node.root / "var/lib/rancher/k3s").exists()


def test_data_dir_itself_a_mount_point_refused(node):
    node.f("/var/lib/longhorn/k3s/agent/x")
    node.mounts("/dev/nvme /var/lib/longhorn/k3s ext4 rw 0 0")
    r = node.run("uninstall", "--yes-node", "node1", env={"K3S_DATA_DIR": "/var/lib/longhorn/k3s"})
    assert r.returncode == 2 and "mount point" in r.stderr
    assert (node.root / "var/lib/longhorn/k3s/agent/x").exists()


def test_kill_stops_if_mount_stays(node):
    node.f("/run/k3s/containerd/x/f")
    node.mounts("tmpfs /run/k3s/containerd/x tmpfs rw 0 0")
    r = node.run("kill", "--yes-node", "node1", env={"STICKY": "1"})
    assert r.returncode == 2 and "still mounted" in r.stderr
    assert (node.root / "run/k3s/containerd/x/f").exists()


def test_local_storage_guard(node):
    server(node)
    node.f("/var/lib/rancher/k3s/storage/pvc-abc_default_data/db", "customer")
    r = node.run("uninstall", "--yes-node", "node1", "--i-removed-the-member")
    assert r.returncode == 2 and "pvc-abc_default_data" in r.stderr and "customer" not in r.stderr
    assert node.calls() == []
    assert (node.root / "var/lib/rancher/k3s/storage/pvc-abc_default_data/db").exists()
    r = node.run("uninstall", "--yes-node", "node1", "--i-removed-the-member", "--wipe-local-storage")
    assert r.returncode == 0, r.stderr
    assert not (node.root / "var/lib/rancher/k3s").exists()


def test_empty_storage_dir_is_fine(node):
    server(node)
    node.d("/var/lib/rancher/k3s/storage")
    assert node.run("uninstall", "--yes-node", "node1", "--i-removed-the-member").returncode == 0


def test_wipe_kubelet_flag(node):
    server(node)
    node.mounts("tmpfs /var/lib/kubelet/pods/p/vol tmpfs rw 0 0")
    r = node.run("uninstall", "--yes-node", "node1", "--i-removed-the-member", "--wipe-kubelet")
    assert r.returncode == 0, r.stderr
    assert not (node.root / "var/lib/kubelet").exists() and not (node.root / "var/lib/cni").exists()
    intact(node)


def test_check_kubelet_cni_are_info_only(node):
    node.f("/var/lib/kubelet/pods/p")
    node.f("/var/lib/cni/x")
    r = node.run("check")
    assert r.returncode == 0
    assert "info: /var/lib/kubelet" in r.stdout and "info: /var/lib/cni" in r.stdout


def test_config_data_dir_mismatch_refused(node):
    node.f("/etc/rancher/k3s/config.yaml", "data-dir: /var/lib/longhorn/k3s\n")
    node.f("/var/lib/rancher/k3s/agent/x")
    r = node.run("uninstall", "--yes-node", "node1", env={"K3S_DATA_DIR": "/var/lib/rancher/k3s"})
    assert r.returncode == 2 and "differs" in r.stderr
    assert (node.root / "var/lib/rancher/k3s/agent/x").exists()
    assert node.calls() == []


def test_config_data_dir_match_ok(node):
    node.f("/etc/rancher/k3s/config.yaml", "data-dir: /var/lib/longhorn/k3s\n")
    node.f("/var/lib/longhorn/k3s/agent/x")
    assert node.run("uninstall", "--yes-node", "node1", env={"K3S_DATA_DIR": "/var/lib/longhorn/k3s"}).returncode == 0


WRAPPERS_ARGS = ("900 /usr/bin/python3 ansible-playbook teardown.yml cilium-cleanup\n"
                 "901 sudo sh /tmp/.ansible/gt-k3s-teardown.sh cilium-cleanup --yes-node node1\n"
                 "902 sh /tmp/.ansible/gt-k3s-teardown.sh cilium-cleanup --yes-node node1\n")
WRAPPERS_COMM = "1 systemd\n900 ansible-playbook\n901 sudo\n902 sh\n"
WRAPPERS_TREE = "1 0\n900 1\n901 900\n902 901\n"


@pytest.mark.parametrize("proc", ["300 containerd-shim", "301 cilium-agent", "302 cilium-envoy-st"])
def test_cilium_cleanup_refuses_with_processes(node, proc):
    node.f("/etc/cni/net.d/05-cilium.conflist")
    node.st("ps_args", WRAPPERS_ARGS)
    node.st("ps_comm", WRAPPERS_COMM + proc + "\n")
    node.st("ps_tree", WRAPPERS_TREE + "300 1\n301 1\n302 1\n")
    r = node.run("cilium-cleanup", "--yes-node", "node1")
    assert r.returncode == 2 and "reboot" in r.stderr
    assert (node.root / "etc/cni/net.d/05-cilium.conflist").exists()
    assert not any(c.startswith(("ip link delete", "iptables-restore", "umount")) for c in node.calls())


@pytest.mark.parametrize("state", ["activating", "deactivating"])
def test_busy_states_count_as_active(node, state):
    node.st("active_kubelet", state + "\n")
    r = node.run("cilium-cleanup", "--yes-node", "node1")
    assert r.returncode == 2 and "kubelet" in r.stderr
    c = node.run("check")
    assert c.returncode == 1 and "unit kubelet is active" in c.stdout


def test_member_hint_uses_loopback_metrics(node):
    server(node)
    r = node.run("uninstall", "--yes-node", "node1")
    assert "127.0.0.1:2381/metrics | grep etcd_server_is_learner" in r.stderr
    assert "2381/health" not in r.stderr


# ---- round two --------------------------------------------------------------------------------
def test_cilium_cleanup_not_triggered_by_own_cmdline_or_wrappers(node):
    node.f("/etc/cni/net.d/05-cilium.conflist")
    node.st("ps_args", WRAPPERS_ARGS)
    node.st("ps_comm", WRAPPERS_COMM)
    node.st("ps_tree", WRAPPERS_TREE)
    r = node.run("cilium-cleanup", "--yes-node", "node1")
    assert r.returncode == 0, r.stderr
    assert not (node.root / "etc/cni/net.d/05-cilium.conflist").exists()


def test_check_not_triggered_by_cmdline_word_cilium(node):
    node.st("ps_args", WRAPPERS_ARGS)
    node.st("ps_comm", WRAPPERS_COMM)
    assert node.run("check").returncode == 0


@pytest.mark.parametrize("target", ["/var/lib/kubelet", "/var/lib/cni", "/var/lib/rancher/k3s"])
def test_mountpoint_itself_refused(node, target):
    server(node)
    node.mounts(f"/dev/x {target} ext4 rw 0 0")
    r = node.run("uninstall", "--yes-node", "node1", "--i-removed-the-member", "--wipe-kubelet")
    assert r.returncode == 2 and "mount point" in r.stderr
    assert node.calls() == []
    assert (node.root / "var/lib/kubelet/pods/p").exists() and (node.root / "etc/rancher/k3s/token").exists()


def test_kubelet_mountpoint_ok_without_wipe_flag(node):
    server(node)
    node.mounts("/dev/x /var/lib/kubelet ext4 rw 0 0")
    assert node.run("uninstall", "--yes-node", "node1", "--i-removed-the-member").returncode == 0
    assert (node.root / "var/lib/kubelet/pods/p").exists()


def test_every_rm_rf_is_one_file_system():
    import re
    src = SCRIPT.read_text()
    code = [l for l in src.splitlines() if not l.lstrip().startswith("#")]
    rms = [l for l in code if re.search(r"\brm -[a-z]*r", l)]
    assert rms and all("--one-file-system" in l for l in rms), rms


def test_kill_keeps_cni_unless_wipe_flag(node):
    node.f("/etc/systemd/system/k3s-agent.service")
    node.f("/var/lib/cni/x")
    assert node.run("kill", "--yes-node", "node1").returncode == 0
    assert (node.root / "var/lib/cni/x").exists()
    assert node.run("kill", "--yes-node", "node1", "--wipe-kubelet").returncode == 0
    assert not (node.root / "var/lib/cni").exists()


def test_mount_prefix_is_anchored(node):
    node.f("/run/k3s/x")
    node.mounts("tmpfs /run/k3s-x tmpfs rw 0 0", "tmpfs /var/lib/kubelet/pods-x tmpfs rw 0 0",
                "tmpfs /run/k3s/a tmpfs rw 0 0", "nsfs /run/netns/cni-abc nsfs rw 0 0")
    assert node.run("kill", "--yes-node", "node1").returncode == 0
    um = sorted(c for c in node.calls() if c.startswith("umount"))
    assert um == ["umount /run/k3s/a", "umount /run/netns/cni-abc"]


def test_no_null_guard_on_root():
    # In production ROOT is empty; "${ROOT:?}" then aborts dash ("parameter not set or null") at the first rm,
    # so uninstall and cilium-cleanup stopped half-way on a real node while every ROOT=tmp test passed.
    import re
    src = SCRIPT.read_text()
    assert not re.search(r"\$\{(ROOT|DATA):\?", src)
    r = subprocess.run(["sh", "-c", 'ROOT=; x="${ROOT:?}/etc"; echo reached'], capture_output=True, text=True)
    assert "reached" not in r.stdout   # why the form above is wrong for an empty ROOT


def test_unreadable_mount_table_refuses_before_anything(node):
    server(node)
    (node.root / "proc/self/mounts").unlink()
    r = node.run("uninstall", "--yes-node", "node1", "--i-removed-the-member")
    assert r.returncode == 2 and "mount" in r.stderr
    assert node.calls() == [] and (node.root / "var/lib/rancher/k3s/server/db/etcd/member").exists()


@pytest.mark.parametrize("unit", ["kubelet", "containerd"])
@pytest.mark.parametrize("mode", ["kill", "uninstall"])
def test_kill_and_uninstall_refuse_while_the_old_clusters_units_run(node, unit, mode):
    server(node)
    node.mounts("tmpfs /var/lib/kubelet/pods/p/volumes/x tmpfs rw 0 0")
    node.st(f"active_{unit}", "active\n")
    r = node.run(mode, "--yes-node", "node1", "--i-removed-the-member")
    assert r.returncode == 2 and unit in r.stderr
    assert not any(c.startswith(("umount", "systemctl stop", "kill", "iptables-restore")) for c in node.calls())
