"""Tests for gt_k3s_preflight.py, gt_k3s_postflight.py and gt_k3s_lib.py.

    uv run --with pytest pytest scripts/k3s-step4 -q

No network, nothing real is contacted: `kubectl` and `ssh` are shims in a temp PATH directory answering from a canned
table (and logging every call); changes.py is a shim file. Each call the scripts make must be in the table, or the shim
answers rc 99 and the test sees it.
"""
from __future__ import annotations

import copy
import json
import os
import re
import stat
import sys
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import gt_k3s_lib as L  # noqa: E402
import gt_k3s_postflight as POST  # noqa: E402
import gt_k3s_preflight as PRE  # noqa: E402

REAL_REPO = HERE.parents[1]
PIN = "v1.36.8+k3s1"

SHIM = f"""#!{sys.executable}
import json, os, sys
db = json.load(open(os.environ["FAKE_DB"]))
prog, a = os.path.basename(sys.argv[0]), sys.argv[1:]
if prog == "kubectl":
    cluster, server, out, i = "new", "", [], 0
    while i < len(a):
        x = a[i]
        if x == "--kubeconfig": cluster = "old"; i += 2
        elif x == "--context": i += 2
        elif x == "--server": server = a[i + 1]; i += 2
        elif x.startswith("--request-timeout"): i += 1
        else: out.append(x); i += 1
    key = cluster + ("@" + server if server else "") + ":" + " ".join(out)
else:
    i = 0; opts = []
    while a[i] == "-o": opts.append(a[i + 1]); i += 2
    assert opts == ["BatchMode=yes", "ConnectTimeout=8"], opts
    assert a[i] == "--", a
    key = "ssh:" + a[i + 1] + ":" + " ".join(a[i + 2:])
open(os.environ["FAKE_LOG"], "a").write(key + "\\n")
e = db.get(key)
if e is None:
    sys.stderr.write("UNEXPECTED " + key + "\\n"); sys.exit(99)
sys.stdout.write(e["out"]); sys.exit(e["rc"])
"""

CHANGES_SHIM = f"""#!{sys.executable}
import os, sys
open(os.environ["FAKE_LOG"], "a").write("changes:" + os.environ.get("COUNCIL_HOST", "") + " " + " ".join(sys.argv[1:]) + "\\n")
sys.stdout.write(open(os.environ["FAKE_CHANGES"]).read())
"""

INVENTORY = """all:
  vars:
    ansible_user: nathan
  children:
    pi5:
      hosts:
        manderly: {ansible_host: 10.4.0.22}
        norcross: {ansible_host: 10.4.0.23}
        oakheart: {ansible_host: 10.4.0.24}
        payne: {ansible_host: 10.4.0.25}
    pi4:
      hosts:
        dalt: {ansible_host: 10.4.0.13}
        harlton: {ansible_host: 10.4.0.17}
        jast: {ansible_host: 10.4.0.19}
        erenford: {ansible_host: 10.4.0.14}
    k3s_servers:
      vars: {k3s_role: server}
      hosts:
        dalt: {k3s_cluster_init: true}
        harlton:
        jast:
    k3s_agents:
      vars: {k3s_role: agent}
      hosts:
        erenford:
    k3s:
      children:
        k3s_servers:
        k3s_agents:
"""
INVENTORY_PRE_JOIN = INVENTORY.replace("        erenford: {ansible_host: 10.4.0.14}\n", "")      # before the card swap: still Talos, not listed
INVENTORY_PRE_JOIN = INVENTORY_PRE_JOIN.replace("      hosts:\n        erenford:\n", "      hosts: {}\n")

ALL_YML = """# Pi 4 MACs (eth0) -> hostname. IPs come from
# the router's DHCP reservations (dalt .13 ... lipps .21).
goldentooth_pi4_macs:
  "d8:3a:dd:8a:7d:aa": allyrion
  "d8:3a:dd:89:c1:0b": bettley
  "d8:3a:dd:8a:7d:ef": cargyll
  "d8:3a:dd:8a:7e:9a": dalt
  "d8:3a:dd:8a:80:3c": erenford
  "d8:3a:dd:89:ef:61": fenn
  "d8:3a:dd:89:aa:7d": gardener
  "d8:3a:dd:89:f9:23": harlton
  "d8:3a:dd:89:fa:fc": inchfield
  "d8:3a:dd:89:f0:4b": jast
  "dc:a6:32:8f:48:50": karstark
  "dc:a6:32:8c:98:75": lipps
"""
DEFAULTS = f"# k3s\nk3s_version: {PIN}\nk3s_sha256:\n  arm64: aa\n"
ERENFORD_MAC = "d8:3a:dd:8a:80:3c"


def node(name, ip, cp=False, ready=True, unsched=False, version=PIN, cidr=None):
    labels = {"kubernetes.io/hostname": name}
    if cp:
        labels.update({L.CP_LABEL: "true", L.ETCD_LABEL: "true"})
    return {"metadata": {"name": name, "labels": labels},
            "spec": {"unschedulable": True} if unsched else {},
            "status": {"conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
                       "addresses": [{"type": "InternalIP", "address": ip}],
                       "nodeInfo": {"kubeletVersion": version, "containerRuntimeVersion": "containerd://2.3.8-k3s1.36"}}}


def lst(*items):
    return json.dumps({"items": list(items)})


NOW = datetime(2026, 12, 23, 16, 0, 0, tzinfo=timezone.utc)


def lease(holder, renew="2026-12-23T15:59:55.123456Z", duration=15):
    spec = {"holderIdentity": holder, "leaseDurationSeconds": duration}
    if renew:
        spec["renewTime"] = renew
    return json.dumps({"spec": spec})


OLD_NAMES = ["allyrion", "bettley", "cargyll", "erenford", "karstark", "lipps", "fenn", "gardener", "inchfield", "harlton2"]
PS_QUIET = "    1     500 /sbin/init\n  1178  9000 /usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal\n"
OSREL = 'PRETTY_NAME="Ubuntu 26.04.1 LTS"\nID=ubuntu\nVERSION_ID="26.04"\n'


class Env:
    """A temp world: repo files, the shim bin dir, the canned answers, the call log."""

    def __init__(self, tmp: Path, monkeypatch, who="erenford", inventory=INVENTORY):
        self.tmp, self.who = tmp, who
        self.repo = tmp / "repo"
        (self.repo / "ansible/roles/k3s/defaults").mkdir(parents=True)
        (self.repo / "ansible/group_vars").mkdir(parents=True)
        (self.repo / "ansible/inventory.yml").write_text(inventory)
        (self.repo / "ansible/group_vars/all.yml").write_text(ALL_YML)
        (self.repo / "ansible/roles/k3s/defaults/main.yml").write_text(DEFAULTS)
        self.bin = tmp / "bin"
        self.bin.mkdir()
        for n in ("kubectl", "ssh"):
            (self.bin / n).write_text(SHIM)
            (self.bin / n).chmod(0o755)
        self.changes_py = tmp / "changes.py"
        self.changes_py.write_text(CHANGES_SHIM)
        self.changes_txt = tmp / "changes.txt"
        self.changes_txt.write_text("chg-20261201-1000-0000 [over] lefford  2026-12-01T10:00:00+00:00..2026-12-01T11:00:00+00:00 | x: y | why: z | expect: -\n")
        self.log = tmp / "calls.log"
        self.log.write_text("")
        self.db: dict = {}
        self.old = tmp / "old.kubeconfig"
        self.old.write_text("")
        monkeypatch.setenv("PATH", f"{self.bin}{os.pathsep}/usr/bin:/bin")
        monkeypatch.setenv("FAKE_DB", str(tmp / "db.json"))
        monkeypatch.setenv("FAKE_LOG", str(self.log))
        monkeypatch.setenv("FAKE_CHANGES", str(self.changes_txt))
        monkeypatch.delenv("GT_CHANGES_PY", raising=False)
        monkeypatch.setenv("GT_K3S_TEST_TODAY", "1")
        monkeypatch.setattr(L, "utcnow", lambda: NOW)
        self.healthy()

    def put(self, key, out="", rc=0):
        self.db[key] = {"out": out, "rc": rc}
        self.flush()

    def flush(self):
        (self.tmp / "db.json").write_text(json.dumps(self.db))

    def ssh(self, name, out, rc=0, host=None):
        self.put(f"ssh:{host or self.who}:{L.SSH_CMDS[name]}", out, rc)

    def healthy(self):
        w = self.who
        self.new_nodes = [node("dalt", "10.4.0.13", True), node("harlton", "10.4.0.17", True), node("jast", "10.4.0.19", True)]
        self.put("new:config current-context", "goldentooth-k3s\n")
        self.put("new@https://10.4.0.6:6443:get --raw /readyz", "ok")
        for ip in ("13", "17", "19"):
            self.put(f"new@https://10.4.0.{ip}:6443:get --raw /readyz", "ok")
        self.put("new:get lease -n kube-system plndr-cp-lock -o json", lease("jast"))
        self.put("new:get lease -n kube-system plndr-svcs-lock -o json", lease("jast"))
        self.sync_nodes()
        # the node, as the new cluster's node (postflight) and as the old cluster's node
        self.ssh("reach", "")
        self.ssh("hostname", w + "\n")
        self.ssh("osrel", OSREL)
        self.ssh("watchdog", "RuntimeWatchdogUSec=15s\n")
        self.ssh("ntp", "NTPSynchronized=yes\n")
        self.ssh("disk", "      Avail\n55848157184\n")
        self.ssh("ps", PS_QUIET)
        self.ssh("ip", "2: eth0    inet 10.4.0.14/24 brd 10.4.0.255 scope global dynamic eth0\n")
        self.ssh("mac", ERENFORD_MAC + "\n")
        self.ssh("kubelet", "inactive\n", rc=3)
        self.ssh("k3sbin", "bash: /usr/local/bin/k3s: No such file or directory\n", rc=127)
        self.old_healthy()

    def sync_nodes(self):
        self.put("new:get nodes -o json", lst(*self.new_nodes))

    def old_healthy(self):
        w = self.who
        nodes = [node(n, f"10.4.1.{i}") for i, n in enumerate(OLD_NAMES)]
        for n in nodes:
            if n["metadata"]["name"] == w:
                n["spec"] = {"unschedulable": True}
        self.old_nodes = nodes
        self.sync_old()
        self.put(f"old:get pods -A --field-selector spec.nodeName={w} -o json", lst())
        self.put("old:get pv -o json", lst({"metadata": {"name": "pv1"}, "spec": {"nodeAffinity": {"required": {"nodeSelectorTerms": [
            {"matchExpressions": [{"key": "kubernetes.io/hostname", "operator": "In", "values": ["fenn"]}]}]}}}}))
        self.put("old:get pvc -A -o json", lst({"metadata": {"name": "c", "namespace": "x", "annotations": {"volume.kubernetes.io/selected-node": "fenn"}}}))
        self.put("old:get kustomizations.kustomize.toolkit.fluxcd.io -A -o json", lst(
            {"metadata": {"name": "apps"}, "status": {"conditions": [{"type": "Ready", "status": "True"}]}}))

    def sync_old(self):
        self.put("old:get nodes -o json", lst(*self.old_nodes))

    def set_changes(self, *lines):
        self.changes_txt.write_text("\n".join(lines) + "\n")

    def calls(self):
        self.flush()
        return self.log.read_text().splitlines()

    def pre(self, capsys, *argv, old=True, today="2026-12-23", step="4.3", phase="before-join", who=None, nodes=True):
        args = ["--node", who or self.who, "--step", step, "--phase", phase, "--repo", str(self.repo),
                "--changes-py", str(self.changes_py)]
        if old:
            args += ["--old-kubeconfig", str(self.old), "--old-nodes", str(len(OLD_NAMES))]
        args += list(argv)
        capsys.readouterr()
        try:
            rc = PRE.main(args, today=date.fromisoformat(today))
        except SystemExit as e:
            rc = e.code
        return rc, capsys.readouterr()


@pytest.fixture
def env(tmp_path, monkeypatch):
    return Env(tmp_path, monkeypatch)


def verb_of(call: str) -> str:
    return re.match(r"^(?:new|old)(?:@https://[\d.]+:\d+)?:(\S+)", call).group(1)


def status_of(out: str, cid: str) -> str:
    m = re.search(rf"^\[(\w+)\s*\] {re.escape(cid)}:", out, re.M)
    assert m, f"{cid} not in output:\n{out}"
    return m.group(1)


# ================================================================ clean pass and the read-only guarantees

def test_clean_pass_before_join(env, capsys):
    rc, o = env.pre(capsys)
    assert rc == 0, o.out
    assert "PASS: " in o.out.splitlines()[-1]
    assert "attendant" in o.out.splitlines()[-1]


def test_every_call_is_read_only_and_the_node_name_is_all_that_varies(env, capsys):
    env.pre(capsys)
    calls = env.calls()
    assert calls
    for c in calls:
        if c.startswith(("new", "old")):
            assert verb_of(c) in ("get", "config"), c
            assert "config set" not in c and "config use" not in c
        elif c.startswith("ssh:"):
            remote = c.split(":", 2)[2]
            assert remote in L.SSH_CMDS.values(), c
        else:
            assert c.startswith("changes:lefford list --recent 720"), c
    assert not any("UNEXPECTED" in x for x in calls)


def test_ssh_command_table_is_read_only():
    bad = re.compile(r"[;&|<>$`\\\"'(){}*?~]")
    verbs = ("true", "hostname", "cat", "systemctl is-active", "systemctl is-enabled", "systemctl show", "timedatectl show",
             "df", "/usr/local/bin/k3s --version", "ip -4 -o addr show", "ps -eo", "journalctl --list-boots")
    for name, cmd in L.SSH_CMDS.items():
        assert not bad.search(cmd), cmd
        assert cmd.startswith(verbs), cmd
        assert not re.search(r"\b(restart|stop|start|enable|disable|rm|kill|reboot|apt|install|mv|tee)\b", cmd), cmd


def test_lib_refuses_write_verbs(env):
    ctx = L.Ctx(PRE.build_parser().parse_args(["--node", "erenford", "--step", "4.3", "--phase", "before-join"]))
    for verb in ("delete", "apply", "patch", "drain", "cordon", "create", "label", "exec", "run", "edit"):
        with pytest.raises(L.Refused):
            ctx.kube("new", verb, "node", "erenford")
    with pytest.raises(KeyError):
        ctx.ssh("systemctl restart k3s")


# ================================================================ gates: each refusal

def test_refuses_fenn_and_gardener_waits_for_step5(env, capsys):
    for n in ("fenn", "gardener"):
        rc, o = env.pre(capsys, who=n)
        assert rc == 1 and "waits for step 5" in o.out
    assert env.calls() == []                    # nothing at all was contacted


@pytest.mark.parametrize("today,msg", [("2026-12-23", "never touched before 2027-03-01"), ("2027-03-01", "waits for step 5")])
def test_inchfield_refused(env, capsys, today, msg):
    rc, o = env.pre(capsys, who="inchfield", today=today)
    assert rc == 1 and msg in o.out and env.calls() == []
    if today < "2027":
        assert "Weirwood" in o.out


def test_inchfield_refused_in_every_step_even_with_purge_flag(env, capsys):
    for step in ("4.3", "4.4", "4.5"):
        rc, o = env.pre(capsys, "--weirwood-purge-verified", "2026-12-30", who="inchfield", today="2027-01-05", step=step)
        assert rc == 1 and "inchfield" in o.out
    assert env.calls() == []


def test_ssh_target_must_be_the_node_or_its_inventory_ip(env, capsys):
    for bad in ("lipps", "10.4.0.99", "evilhost", "dalt"):
        rc, o = env.pre(capsys, "--ssh-target", bad)
        assert rc == 1 and "--ssh-target" in o.err and env.calls() == []
    env.put("ssh:10.4.0.14:true", "")
    for k in [k for k in env.db if k.startswith("ssh:erenford:")]:
        env.db[k.replace("ssh:erenford:", "ssh:10.4.0.14:")] = env.db[k]
    env.flush()
    rc, o = env.pre(capsys, "--ssh-target", "10.4.0.14")
    assert rc == 0, o.out
    rc, o = env.pre(capsys, "--ssh-target", "erenford")
    assert rc == 0
    rc = POST.main(["--node", "harlton", "--step", "4.2", "--role", "server", "--ssh-target", "jast", "--repo", str(env.repo)])
    assert rc == 1


def test_hostname_mismatch_is_a_gate_for_the_rest(env, capsys):
    env.ssh("hostname", "someone-else\n")
    rc, o = env.pre(capsys)
    assert rc == 1 and status_of(o.out, "node.hostname") == "FAIL"
    for cid in ("node.os", "node.watchdog", "node.kubelet_inactive", "node.no_k3s_yet", "old.flux"):
        assert status_of(o.out, cid) == "SKIP" and "gate node.hostname failed" in o.out
    assert not [c for c in env.calls() if c.endswith("cat /etc/os-release")]


def test_pi5_refused_for_43(env, capsys):
    rc, o = env.pre(capsys, who="manderly")
    assert rc == 1 and "never 4.3" in o.out and env.calls() == []


@pytest.mark.parametrize("who", ["allyrion", "bettley", "cargyll", "velaryon", "dalt"])
def test_other_nodes_refused_for_43(env, capsys, who):
    rc, o = env.pre(capsys, who=who)
    assert rc == 1 and "is not a step 4.3 node" in o.out and env.calls() == []


def test_44_refused_before_march_without_purge(env, capsys):
    env.who = "payne"
    rc, o = env.pre(capsys, step="4.4", who="payne")
    assert rc == 1 and "refused before 2027-03-01" in o.out and env.calls() == []


def test_44_pi4_node_refused(env, capsys):
    rc, o = env.pre(capsys, step="4.4", who="erenford", today="2027-03-02")
    assert rc == 1 and "not a step 4.4 node" in o.out


def test_44_purge_date_in_the_future_refused(env, capsys):
    rc, o = env.pre(capsys, "--weirwood-purge-verified", "2027-02-01", step="4.4", who="payne")
    assert rc == 1 and "in the future" in o.out


def test_44_with_purge_verified_gets_past_the_gates(env, capsys):
    env.who = "payne"
    rc, o = env.pre(capsys, "--weirwood-purge-verified", "2026-12-30", today="2027-01-05", step="4.4", who="payne", phase="before-drain")
    assert status_of(o.out, "gate.weirwood_purge") == "PASS" and status_of(o.out, "gate.node") == "PASS"
    assert "attendant.weirwood_snapshot" in o.out and "weirwood-backup-manual" in o.out
    assert "seaweedfs_health" in o.out and "etcd_snapshot" in o.out


def test_44_after_purge_date_no_flag_needed(env, capsys):
    rc, o = env.pre(capsys, step="4.4", who="payne", today="2027-03-01", phase="before-drain")
    assert status_of(o.out, "gate.weirwood_purge") == "PASS"


def test_44_two_seaweedfs_nodes_down_refused(env, capsys):
    rc, o = env.pre(capsys, "--weirwood-purge-verified", "2026-12-30", "--seaweedfs-down", "oakheart", today="2027-01-05", step="4.4", who="payne")
    assert rc == 1 and "two SeaweedFS storage nodes" in o.out and "oakheart" in o.out and env.calls() == []


def test_44_seaweedfs_down_other_than_storage_ignored(env, capsys):
    rc, o = env.pre(capsys, "--weirwood-purge-verified", "2026-12-30", "--seaweedfs-down", "erenford", today="2027-01-05", step="4.4", who="payne", phase="before-drain")
    assert status_of(o.out, "gate.seaweedfs_two_down") == "PASS"


def test_44_node_itself_listed_down_is_not_two(env, capsys):
    rc, o = env.pre(capsys, "--weirwood-purge-verified", "2026-12-30", "--seaweedfs-down", "payne", today="2027-01-05", step="4.4", who="payne", phase="before-drain")
    assert status_of(o.out, "gate.seaweedfs_two_down") == "PASS"


def test_44_old_cluster_sees_a_storage_node_down(env, capsys):
    env.who = "payne"
    env.old_nodes = [node(n, "1.1.1.1") for n in ("allyrion", "bettley", "cargyll", "payne", "oakheart")]
    env.old_nodes[4] = node("oakheart", "1.1.1.1", ready=False)
    env.sync_old()
    env.put("old:get pods -A --field-selector spec.nodeName=payne -o json", lst())
    rc, o = env.pre(capsys, "--weirwood-purge-verified", "2026-12-30", today="2027-01-05", step="4.4", who="payne", phase="before-drain")
    assert status_of(o.out, "old.seaweed_down") == "FAIL" and rc == 1


def test_45_requires_before_drain_and_node_already_in_new_cluster(env, capsys):
    rc, o = env.pre(capsys, "--weirwood-purge-verified", "2026-12-30", today="2027-01-05", step="4.5", who="payne", phase="before-join")
    assert rc == 1 and "not meaningful for step 4.5" in o.out
    rc, o = env.pre(capsys, "--weirwood-purge-verified", "2026-12-30", today="2027-01-05", step="4.5", who="payne", phase="before-drain")
    assert status_of(o.out, "new.node_absent") == "FAIL" and "4.5 comes after 4.4" in o.out


def test_45_before_drain_expects_the_pi5_in_its_k3s_group(env, capsys):
    env.new_nodes.append(node("payne", "10.4.0.25", True))
    env.sync_nodes()
    inv = INVENTORY.replace("        jast:\n", "        jast:\n        payne:\n")
    (env.repo / "ansible/inventory.yml").write_text(inv)
    rc, o = env.pre(capsys, "--weirwood-purge-verified", "2026-12-30", today="2027-01-05", step="4.5", who="payne", phase="before-drain")
    assert status_of(o.out, "inventory.groups") == "PASS", o.out
    (env.repo / "ansible/inventory.yml").write_text(INVENTORY)
    rc, o = env.pre(capsys, "--weirwood-purge-verified", "2026-12-30", today="2027-01-05", step="4.5", who="payne", phase="before-drain")
    assert status_of(o.out, "inventory.groups") == "FAIL" and "k3s_servers after 4.4" in o.out
    (env.repo / "ansible/inventory.yml").write_text(inv.replace("        jast:\n        payne:\n", "        jast:\n").replace("        erenford:\n    k3s:", "        payne:\n    k3s:"))
    rc, o = env.pre(capsys, "--weirwood-purge-verified", "2026-12-30", today="2027-01-05", step="4.5", who="payne", phase="before-drain")
    assert status_of(o.out, "inventory.groups") == "FAIL"        # payne is a server in 4.4: not an agent


def test_45_ok_when_node_is_ready_and_other_storage_nodes_fine(env, capsys):
    env.who = "payne"
    env.new_nodes += [node("payne", "10.4.0.25", True), node("oakheart", "10.4.0.24", True)]
    env.sync_nodes()
    for k in [k for k in env.db if k.startswith("ssh:erenford")]:
        env.db[k.replace("ssh:erenford", "ssh:payne")] = env.db[k]
    env.ssh("hostname", "payne\n", host="payne")
    env.ssh("osrel", 'ID=ubuntu\nVERSION_ID="25.10"\n', host="payne")
    env.ssh("ip", "inet 10.4.0.25/24\n", host="payne")
    rc, o = env.pre(capsys, "--weirwood-purge-verified", "2026-12-30", "--expect-servers", "5", today="2027-01-05", step="4.5", who="payne", phase="before-drain")
    assert status_of(o.out, "new.node_absent") == "PASS" and status_of(o.out, "new.seaweed_others") == "PASS"
    assert status_of(o.out, "node.os") == "PASS"


@pytest.mark.parametrize("today,refused", [("2026-12-26", False), ("2026-12-27", True), ("2026-12-28", True), ("2026-12-29", True), ("2026-12-30", False)])
def test_date_window(env, capsys, today, refused):
    rc, o = env.pre(capsys, today=today, phase="before-drain", old=False)
    assert (status_of(o.out, "gate.date") == "FAIL") is refused
    if refused:
        assert rc == 1 and env.calls() == []         # no command ran after the gate


@pytest.mark.parametrize("reason", ["Nathan said so", " ", ""])
def test_date_window_has_no_override(env, capsys, reason):
    rc, o = env.pre(capsys, "--override-date-window", reason, today="2026-12-28")
    assert rc == 1 and env.calls() == [] and "gate.date" not in o.out          # the flag no longer exists
    rc, o = env.pre(capsys, today="2026-12-28")
    assert status_of(o.out, "gate.date") == "FAIL" and "no override" in o.out
    with pytest.raises(SystemExit) as e:
        POST.main(["--node", "harlton", "--step", "4.2", "--role", "server", "--override-date-window", reason, "--repo", str(env.repo)])
    assert e.value.code == 1


def test_today_flag_does_not_exist(env, capsys):
    for script, extra in ((PRE, ["--phase", "before-join"]), (POST, ["--role", "server"])):
        with pytest.raises(SystemExit) as e:
            script.main(["--node", "harlton", "--step", "4.2", "--today", "2026-12-30", "--repo", str(env.repo)] + extra)
        assert e.value.code == 1
    assert env.calls() == []


def test_env_today_only_with_the_test_switch(env, capsys, monkeypatch):
    monkeypatch.setenv("GT_K3S_TODAY", "2026-12-28")
    args = ["--node", "erenford", "--step", "4.3", "--phase", "before-drain", "--repo", str(env.repo), "--changes-py", str(env.changes_py)]
    assert PRE.main(args) == 1 and status_of(capsys.readouterr().out, "gate.date") == "FAIL"
    monkeypatch.delenv("GT_K3S_TEST_TODAY")
    PRE.main(args)                                   # the real date (Dec 2026 or later) is used: the env date is ignored
    assert L.resolve_today() == date.today()
    monkeypatch.setenv("GT_K3S_TEST_TODAY", "0")
    assert L.resolve_today() == date.today()


@pytest.mark.parametrize("bad", ["2026-12-29", "2026-12-20", "2026-12-01"])
def test_purge_verified_before_dec_30_is_refused(env, capsys, bad):
    rc, o = env.pre(capsys, "--weirwood-purge-verified", bad, today="2027-01-05", step="4.4", who="payne", phase="before-drain")
    assert rc == 1 and status_of(o.out, "gate.weirwood_purge") == "FAIL" and "before 2026-12-30" in o.out and env.calls() == []


def test_postflight_44_without_purge_flag_is_refused_before_any_ssh(env, capsys):
    argv = ["--node", "payne", "--step", "4.4", "--role", "server", "--repo", str(env.repo), "--timeout", "0"]
    TODAY = date(2027, 1, 5)
    rc = POST.main(argv, today=TODAY)
    out = capsys.readouterr().out
    assert rc == 1 and status_of(out, "gate.weirwood_purge") == "FAIL" and env.calls() == []
    rc = POST.main(argv + ["--weirwood-purge-verified", "2026-12-29"], today=TODAY)
    assert rc == 1 and env.calls() == []
    capsys.readouterr()
    POST.main(argv + ["--weirwood-purge-verified", "2026-12-30"], today=TODAY)
    assert status_of(capsys.readouterr().out, "gate.weirwood_purge") == "PASS"
    POST.main(["--node", "payne", "--step", "4.4", "--role", "server", "--repo", str(env.repo), "--timeout", "0"], today=date(2027, 3, 1))
    assert status_of(capsys.readouterr().out, "gate.weirwood_purge") == "PASS"


def test_date_window_applies_to_postflight(env, capsys):
    rc = POST.main(["--node", "harlton", "--step", "4.2", "--role", "server", "--repo", str(env.repo)], today=date(2026, 12, 28))
    assert rc == 1 and env.calls() == []


# ================================================================ argument injection

@pytest.mark.parametrize("bad", ["erenford;touch /tmp/x", "erenford && id", "-oProxyCommand=touch", "../erenford", "erenford ", "ERENFORD",
                                 "erenford\nlipps", "$(id)", "`id`", "erenford|x", "", "e", "erenford.lan", "a" * 40])
def test_node_injection_refused_before_anything_runs(env, capsys, bad):
    for script in (PRE, POST):
        argv = ["--node", bad, "--step", "4.3", "--repo", str(env.repo)] + (["--phase", "before-join"] if script is PRE else ["--role", "agent"])
        with pytest.raises(SystemExit) as e:
            script.main(argv)
        assert e.value.code == 1
    assert env.calls() == []
    assert "REFUSED" in capsys.readouterr().err


@pytest.mark.parametrize("flag,val", [("--ssh-target", "-oProxyCommand=x"), ("--ssh-target", "a b"), ("--ssh-target", "x;y"),
                                      ("--seaweedfs-down", "a;b"), ("--weirwood-purge-verified", "tomorrow"), ("--change-id", "x; rm"),
                                      ])
def test_other_args_validated(env, capsys, flag, val):
    try:
        code = PRE.main(["--node", "erenford", "--step", "4.3", "--phase", "before-join", flag, val, "--repo", str(env.repo)])
    except SystemExit as e:
        code = e.code
    assert code == 1 and env.calls() == []


def test_usage_error_exit_is_1_not_2(env):
    with pytest.raises(SystemExit) as e:
        PRE.main(["--node", "erenford"])
    assert e.value.code == 1


def test_node_name_is_never_inside_a_remote_command(env, capsys):
    env.pre(capsys)
    for c in env.calls():
        if c.startswith("ssh:"):
            assert "erenford" not in c.split(":", 2)[2]


# ================================================================ STOP conditions

def stop(env, capsys, cid, **kw):
    rc, o = env.pre(capsys, **kw)
    assert rc == 1, o.out
    assert status_of(o.out, cid) == "FAIL", o.out
    assert "STOP:" in o.out
    return o.out


def test_wrong_context_stops_everything_cluster_side(env, capsys):
    env.put("new:config current-context", "goldentooth\n")
    out = stop(env, capsys, "new.context")
    assert "'goldentooth'" in out
    assert not [c for c in env.calls() if c.startswith("new:get") or c.startswith("new@")]
    assert not [c for c in env.calls() if c.startswith(("ssh", "old"))]


def test_context_command_failure_stops(env, capsys):
    env.put("new:config current-context", "error: current-context is not set\n", rc=1)
    stop(env, capsys, "new.context")


def test_node_not_ready_in_new_cluster(env, capsys):
    env.new_nodes[1] = node("harlton", "10.4.0.17", True, ready=False)
    env.sync_nodes()
    assert "harlton" in stop(env, capsys, "new.nodes_ready")


def test_two_control_planes_only(env, capsys):
    env.new_nodes[2] = node("jast", "10.4.0.19", False)
    env.sync_nodes()
    stop(env, capsys, "new.control_planes")


def test_version_off_the_pin(env, capsys):
    env.new_nodes[0] = node("dalt", "10.4.0.13", True, version="v1.36.9+k3s1")
    env.sync_nodes()
    assert "dalt" in stop(env, capsys, "new.version")


def test_pin_is_read_from_the_role(env, capsys):
    (env.repo / "ansible/roles/k3s/defaults/main.yml").write_text("k3s_version: v1.37.0+k3s1\n")
    stop(env, capsys, "new.version")


def test_vip_not_answering(env, capsys):
    env.put("new@https://10.4.0.6:6443:get --raw /readyz", "connection refused", rc=1)
    stop(env, capsys, "new.api_vip")


@pytest.mark.parametrize("which,out,rc", [("plndr-cp-lock", "", 1), ("plndr-svcs-lock", lease(""), 0), ("plndr-svcs-lock", lease("ghost"), 0)])
def test_kubevip_lease_problems(env, capsys, which, out, rc):
    env.put(f"new:get lease -n kube-system {which} -o json", out, rc)
    assert which in stop(env, capsys, "new.kubevip_leases")


def test_node_already_exists_in_new_cluster(env, capsys):
    env.new_nodes.append(node("erenford", "10.4.0.14"))
    env.sync_nodes()
    stop(env, capsys, "new.node_absent")


def test_rejoin_flag_accepts_existing_node(env, capsys):
    env.new_nodes.append(node("erenford", "10.4.0.14"))
    env.sync_nodes()
    rc, o = env.pre(capsys, "--rejoin")
    assert status_of(o.out, "new.node_absent") == "PASS"


# -- change records

CH = "chg-20261223-1500-ab12 [open] goldentooth-k3s erenford,lipps 2026-12-23T15:00:00+00:00..2026-12-23T16:00:00+00:00 | Rook: join | why: 4.3 | expect: x"


def ch(cid="chg-20261223-1500-ab12", state="open", system="goldentooth-k3s", nodes="erenford"):
    return f"{cid} [{state}] {system} {nodes} 2026-12-23T15:00:00+00:00..2026-12-23T16:00:00+00:00 | Rook: join | why: 4.3 | expect: x"


def test_other_change_open_stops(env, capsys):
    env.set_changes(ch("chg-20261223-0900-ffff", nodes="dalt"))
    assert "chg-20261223-0900-ffff" in stop(env, capsys, "changes.one_open")


def test_overdue_change_stops(env, capsys):
    env.set_changes(ch("chg-20261223-0900-ffff", state="overdue"))
    stop(env, capsys, "changes.one_open")


def test_change_in_grace_or_other_system_does_not_block(env, capsys):
    env.set_changes(ch("chg-1111-aaaa", state="grace"), ch("chg-2222-bbbb", system="lefford"))
    rc, o = env.pre(capsys)
    assert status_of(o.out, "changes.one_open") == "PASS"


def test_change_id_must_be_the_one_open_and_name_the_node(env, capsys):
    env.set_changes(ch(nodes="erenford,lipps"))
    rc, o = env.pre(capsys, "--change-id", "chg-20261223-1500-ab12")
    assert status_of(o.out, "changes.one_open") == "PASS" and rc == 0
    env.set_changes(ch(nodes="lipps"))
    rc, o = env.pre(capsys, "--change-id", "chg-20261223-1500-ab12")
    assert status_of(o.out, "changes.one_open") == "FAIL" and "not erenford" in o.out
    env.set_changes(ch(state="over"))
    rc, o = env.pre(capsys, "--change-id", "chg-20261223-1500-ab12")
    assert status_of(o.out, "changes.one_open") == "FAIL" and "is over, it must be open" in o.out


def test_change_id_plus_a_second_open_change_stops(env, capsys):
    env.set_changes(ch(), ch("chg-9999-zzzz", nodes="dalt"))
    rc, o = env.pre(capsys, "--change-id", "chg-20261223-1500-ab12")
    assert status_of(o.out, "changes.one_open") == "FAIL" and "chg-9999-zzzz" in o.out


REAL_LOG_SHIM = f"""#!{sys.executable}
import os, sys
if os.environ.get("COUNCIL_HOST") == "lefford":
    print(open(os.environ["FAKE_CHANGES"]).read(), end="")      # the real log
else:
    print("no changes in the last " + sys.argv[-1] + " h")        # the per-user empty log
"""


def test_changes_py_is_run_with_the_lefford_log(env, capsys):
    env.changes_py.write_text(REAL_LOG_SHIM)
    env.set_changes(ch("chg-20261223-0900-ffff", nodes="dalt"))
    stop(env, capsys, "changes.one_open")                     # sees the other open change only because COUNCIL_HOST=lefford is set
    assert "COUNCIL_HOST=lefford" in env.pre(capsys)[1].out
    assert "COUNCIL_HOST" not in os.environ or os.environ["COUNCIL_HOST"] != "lefford"      # only the child got it


def test_empty_change_log_is_a_skip_not_a_pass(env, capsys):
    env.set_changes("no changes in the last 720 h")
    rc, o = env.pre(capsys)
    assert status_of(o.out, "changes.one_open") == "SKIP" and "wrong (per-user, empty) log" in o.out and rc == 2
    rc, o = env.pre(capsys, "--changes-empty-ok")
    assert status_of(o.out, "changes.one_open") == "PASS" and rc == 0


def test_read_changes_helper_is_reusable(env):
    recs, why = L.read_changes(env.changes_py)
    assert why == "" and recs[0]["id"] == "chg-20261201-1000-0000"
    env.set_changes("no changes in the last 720 h")
    assert L.read_changes(env.changes_py) == ([], "")
    env.set_changes("garbage")
    assert L.read_changes(env.changes_py)[0] is None


@pytest.mark.parametrize("line,why", [(ch(state="grace"), "is grace, it must be open"), (ch(state="overdue"), "is overdue, it must be open"),
                                       (ch(system="lefford"), "not goldentooth")])
def test_change_id_must_be_open_goldentooth(env, capsys, line, why):
    env.set_changes(line)
    rc, o = env.pre(capsys, "--change-id", "chg-20261223-1500-ab12")
    assert status_of(o.out, "changes.one_open") == "FAIL" and why in o.out


def test_changes_list_broken_or_unparseable_stops(env, capsys):
    env.set_changes("Traceback (most recent call last):")
    stop(env, capsys, "changes.one_open")


def test_changes_format_contract_with_the_real_changes_py():
    real = Path.home() / "Projects/ndouglas/small-council/infra/changes"
    if not (real / "changes.py").exists():
        pytest.skip("small-council checkout not found")
    sys.path.insert(0, str(real))
    import changes as C  # noqa: E402
    from datetime import datetime, timezone
    now = datetime(2026, 12, 23, 15, 30, tzinfo=timezone.utc)
    for nodes in (["erenford", "lipps"], []):
        d = {"id": "chg-20261223-1500-ab12", "system": "goldentooth-k3s", "nodes": nodes, "at": "2026-12-23T15:00:00+00:00",
             "ends": "2026-12-23T16:00:00+00:00", "who": "Rook", "what": "x | y", "why": "z", "expect": "e"}
        got = L.parse_changes(C.describe(d, now))
        assert got and got[0]["state"] == "open" and got[0]["nodes"] == nodes and got[0]["system"] == "goldentooth-k3s"


# -- inventory

def test_talos_node_in_pi4_group_before_drain_stops(env, capsys):
    (env.repo / "ansible/inventory.yml").write_text(INVENTORY.replace("      hosts:\n        erenford:\n", "      hosts: {}\n"))
    out = stop(env, capsys, "inventory.groups", phase="before-drain")
    assert "pi4" in out and "Talos" in out or "old cluster" in out


def test_node_in_k3s_agents_before_drain_stops(env, capsys):
    (env.repo / "ansible/inventory.yml").write_text(INVENTORY.replace("        erenford: {ansible_host: 10.4.0.14}\n", ""))
    stop(env, capsys, "inventory.groups", phase="before-drain")


def test_before_drain_clean_inventory_passes(env, capsys):
    (env.repo / "ansible/inventory.yml").write_text(INVENTORY_PRE_JOIN)
    rc, o = env.pre(capsys, phase="before-drain")
    assert status_of(o.out, "inventory.groups") == "PASS"


def test_node_in_k3s_servers_for_43_stops(env, capsys):
    (env.repo / "ansible/inventory.yml").write_text(INVENTORY.replace("        jast:\n", "        jast:\n        erenford:\n"))
    stop(env, capsys, "inventory.groups")


def test_before_join_needs_node_in_k3s_agents(env, capsys):
    (env.repo / "ansible/inventory.yml").write_text(INVENTORY.replace("      hosts:\n        erenford:\n", "      hosts: {}\n"))
    assert "is not in k3s_agents" in stop(env, capsys, "inventory.groups")


def test_before_join_needs_node_in_pi4(env, capsys):
    (env.repo / "ansible/inventory.yml").write_text(INVENTORY_PRE_JOIN)
    assert "not in the pi4 group" in stop(env, capsys, "inventory.groups")


def test_inventory_ip_must_match_reservation(env, capsys):
    (env.repo / "ansible/inventory.yml").write_text(INVENTORY.replace("10.4.0.14", "10.4.0.99"))
    assert "10.4.0.14" in stop(env, capsys, "inventory.ip")


def test_reservation_derivation_and_mac_table():
    assert L.reservation_ip(ALL_YML, "erenford") == "10.4.0.14"
    assert L.reservation_ip(ALL_YML, "lipps") == "10.4.0.21"
    assert L.reservation_ip(ALL_YML, "nobody") is None
    assert L.reservation_ip(ALL_YML.replace(".21", ".25"), "erenford") is None          # table doesn't fit the comment: no guess
    assert len(L.parse_macs(ALL_YML)) == 12


# -- the node over ssh

def test_ssh_unreachable_stops_and_skips_the_rest(env, capsys):
    env.ssh("reach", "ssh: connect to host erenford port 22: No route to host", rc=255)
    rc, o = env.pre(capsys)
    assert status_of(o.out, "node.reach") == "FAIL" and status_of(o.out, "node.hostname") == "SKIP" and rc == 1


@pytest.mark.parametrize("name,out,rc,cid", [
    ("hostname", "gt-8a80\n", 0, "node.hostname"),
    ("osrel", 'ID=ubuntu\nVERSION_ID="25.10"\n', 0, "node.os"),
    ("osrel", 'ID=debian\nVERSION_ID="26.04"\n', 0, "node.os"),
    ("watchdog", "RuntimeWatchdogUSec=0\n", 0, "node.watchdog"),
    ("watchdog", "RuntimeWatchdogUSec=infinity\n", 0, "node.watchdog"),
    ("ntp", "NTPSynchronized=no\n", 0, "node.clock"),
    ("disk", "      Avail\n3000000000\n", 0, "node.disk"),
    ("ps", PS_QUIET + "  2200   30 apt-get -y upgrade\n", 0, "node.pkg_locks"),
    ("ps", PS_QUIET + "  2201   30 /usr/bin/dpkg --configure -a\n", 0, "node.pkg_locks"),
    ("mac", "aa:bb:cc:dd:ee:ff\n", 0, "node.mac"),
    ("mac", "d8:3a:dd:8a:7e:9a\n", 0, "node.mac"),                       # dalt's card in erenford's slot
    ("kubelet", "active\n", 0, "node.kubelet_inactive"),
    ("k3sbin", "k3s version v1.35.1+k3s1 (abc)\n", 0, "node.no_k3s_yet"),
    ("ip", "2: eth0    inet 10.4.0.150/24\n", 0, "node.ip"),
])
def test_node_side_stop_conditions(env, capsys, name, out, rc, cid):
    env.ssh(name, out, rc)
    stop(env, capsys, cid)


@pytest.mark.parametrize("out,rc,passes", [("inactive\n", 4, True), ("inactive\n", 3, True), ("failed\n", 3, True), ("unknown\n", 4, True),
                                           ("active\n", 0, False), ("activating\n", 3, False), ("deactivating\n", 3, False), ("", 4, False),
                                           ("inactive\n", 255, False)])
def test_kubelet_decided_on_stdout_not_rc(env, capsys, out, rc, passes):
    env.ssh("kubelet", out, rc)
    r, o = env.pre(capsys)
    assert (status_of(o.out, "node.kubelet_inactive") == "PASS") is passes


def test_k3s_at_the_pin_is_fine(env, capsys):
    env.ssh("k3sbin", f"k3s version {PIN} (abc)\ngo version go1.26\n")
    rc, o = env.pre(capsys)
    assert status_of(o.out, "node.no_k3s_yet") == "PASS"


def test_unattended_upgrade_is_reported_and_the_role_stops_it(env, capsys):
    env.ssh("ps", PS_QUIET + "  3000 4000 /usr/bin/python3 /usr/bin/unattended-upgrade\n")
    rc, o = env.pre(capsys)
    assert rc == 0 and "unattended-upgrade is running: pid 3000 (running 4000s)" in o.out and "role stops it" in o.out


@pytest.mark.parametrize("args,kind", [
    ("/usr/bin/python3 /usr/bin/unattended-upgrade --download-only", "uu"),
    ("/usr/bin/python3 /usr/bin/unattended-upgrade -v", "uu"),
    ("/usr/bin/python3 /usr/bin/unattended-upgrade", "uu"),
    ("/bin/sh /usr/lib/apt/apt.systemd.daily lock_is_held update", "other"),
    ("/usr/bin/python3 /usr/lib/apt/apt.systemd.daily x", "other"),
    ("/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal", None),
    ("/usr/bin/python3 /usr/bin/unattended-upgrades-notes", None),
])
def test_package_holder_patterns(args, kind):
    uu, other = L.package_holders(f"  900   77 {args}\n")
    assert (bool(uu), bool(other)) == (kind == "uu", kind == "other")


def test_download_only_run_is_seen_by_both_scripts(env, capsys):
    env.ssh("ps", "  3000 40 /usr/bin/python3 /usr/bin/unattended-upgrade --download-only\n")
    rc, o = env.pre(capsys)
    assert "unattended-upgrade is running: pid 3000" in o.out
    env.ssh("ps", "  3001 40 /bin/sh /usr/lib/apt/apt.systemd.daily update\n")
    rc, o = env.pre(capsys)
    assert status_of(o.out, "node.pkg_locks") == "FAIL"


def test_shutdown_helper_is_not_a_lock_holder():
    assert L.package_holders(PS_QUIET) == ([], [])


def test_before_drain_43_never_contacts_the_talos_node(env, capsys):
    (env.repo / "ansible/inventory.yml").write_text(INVENTORY_PRE_JOIN)
    env.old_nodes = [node(n, "1.1.1.1") for n in OLD_NAMES]
    env.sync_old()
    rc, o = env.pre(capsys, phase="before-drain")
    assert not [c for c in env.calls() if c.startswith("ssh")]
    assert "Talos node with no ssh" in o.out and "node.hostname" in o.out.split("not applicable")[1]
    assert rc == 0, o.out


# -- the old cluster

def test_no_old_kubeconfig_skips_and_exits_2(env, capsys):
    rc, o = env.pre(capsys, old=False)
    assert rc == 2
    skips = [l for l in o.out.splitlines() if l.startswith("[SKIP")]
    assert len(skips) >= 7 and all("old cluster not checked" in l for l in skips)
    assert not [c for c in env.calls() if c.startswith("old")]
    assert "PASS WITH SKIPS (not a clean pass)" in o.out.splitlines()[-1]


def test_failure_beats_skip(env, capsys):
    env.ssh("hostname", "wrong\n")
    rc, o = env.pre(capsys, old=False)
    assert rc == 1


def test_old_count_without_old_nodes_is_skip(env, capsys):
    args = ["--node", "erenford", "--step", "4.3", "--phase", "before-join", "--repo", str(env.repo),
            "--changes-py", str(env.changes_py), "--old-kubeconfig", str(env.old)]
    capsys.readouterr()
    rc = PRE.main(args, today=date(2026, 12, 23))
    out = capsys.readouterr().out
    assert status_of(out, "old.node_count") == "SKIP" and rc == 2


def test_old_wrong_kubeconfig_is_caught(env, capsys):
    env.old_nodes = [node(n, "1") for n in ("dalt", "harlton", "jast")]
    env.sync_old()
    rc, o = env.pre(capsys)
    assert status_of(o.out, "old.identity") == "FAIL" and status_of(o.out, "old.pods") == "FAIL" and rc == 1


def test_before_join_node_still_schedulable_stops(env, capsys):
    for n in env.old_nodes:
        n["spec"] = {}
    env.sync_old()
    assert "drain" in stop(env, capsys, "old.node_state")


def test_before_join_node_object_deleted_is_fine(env, capsys):
    env.old_nodes = [n for n in env.old_nodes if n["metadata"]["name"] != "erenford"]
    env.sync_old()
    rc, o = env.pre(capsys, "--old-nodes", "9")
    assert status_of(o.out, "old.node_state") == "PASS" and "already deleted" in o.out


def test_before_drain_wants_ready_and_schedulable(env, capsys):
    (env.repo / "ansible/inventory.yml").write_text(INVENTORY_PRE_JOIN)
    rc, o = env.pre(capsys, phase="before-drain")
    assert status_of(o.out, "old.node_state") == "FAIL"           # the fixture node is cordoned already


def test_pod_left_on_node_stops_but_daemonset_pods_do_not(env, capsys):
    pod = lambda n, owner: {"metadata": {"name": n, "namespace": "x", "ownerReferences": [{"kind": owner}]}, "status": {"phase": "Running"}}
    env.put("old:get pods -A --field-selector spec.nodeName=erenford -o json", lst(pod("ds-1", "DaemonSet")))
    rc, o = env.pre(capsys)
    assert status_of(o.out, "old.pods") == "PASS"
    env.put("old:get pods -A --field-selector spec.nodeName=erenford -o json", lst(pod("ds-1", "DaemonSet"), pod("app-1", "ReplicaSet")))
    assert "x/app-1" in stop(env, capsys, "old.pods")


def test_pv_node_affinity_pins_node(env, capsys):
    env.put("old:get pv -o json", lst({"metadata": {"name": "local-pv"}, "spec": {"nodeAffinity": {"required": {"nodeSelectorTerms": [
        {"matchExpressions": [{"key": "kubernetes.io/hostname", "operator": "In", "values": ["erenford"]}]}]}}}}))
    assert "local-pv" in stop(env, capsys, "old.pv_affinity")


def test_pvc_selected_node_pins_node(env, capsys):
    env.put("old:get pvc -A -o json", lst({"metadata": {"name": "data", "namespace": "app", "annotations": {"volume.kubernetes.io/selected-node": "erenford"}}}))
    assert "app/data" in stop(env, capsys, "old.pvc_selected_node")


def test_old_other_node_not_ready_stops(env, capsys):
    env.old_nodes[6] = node("fenn", "1", ready=False)
    env.sync_old()
    assert "fenn" in stop(env, capsys, "old.others_ready")


def test_old_node_count_mismatch_stops(env, capsys):
    rc, o = env.pre(capsys, "--old-nodes", "14")
    assert status_of(o.out, "old.node_count") == "FAIL" and rc == 1


def test_flux_not_ready_stops(env, capsys):
    env.put("old:get kustomizations.kustomize.toolkit.fluxcd.io -A -o json", lst(
        {"metadata": {"name": "apps"}, "status": {"conditions": [{"type": "Ready", "status": "False"}]}}))
    assert "apps" in stop(env, capsys, "old.flux")


def test_old_cluster_kubectl_failure_is_a_fail_not_a_pass(env, capsys):
    env.put("old:get pv -o json", "Unable to connect", rc=1)
    stop(env, capsys, "old.pv_affinity")


def test_watchdog_alert_is_printed_never_run(env, capsys):
    rc, o = env.pre(capsys)
    assert "attendant.watchdog_alert" in o.out and "alertmanager" in o.out
    assert not any("alerts" in c for c in env.calls())


def test_attendant_lines_follow_the_step(env, capsys):
    rc, o = env.pre(capsys, "--weirwood-purge-verified", "2026-12-30", today="2027-01-05", step="4.4", who="payne", phase="before-drain")
    assert "on lefford: sudo systemctl start gt-etcd-snapshot.service" in o.out and "talosctl etcd snapshot" not in o.out
    snap = [l for l in o.out.splitlines() if "attendant cmd: kubectl --kubeconfig" in l and "weirwood-backup" in l]
    assert snap and "only if" not in snap[0]
    env.new_nodes.append(node("payne", "10.4.0.25", True))
    env.sync_nodes()
    rc, o = env.pre(capsys, "--weirwood-purge-verified", "2026-12-30", today="2027-01-05", step="4.5", who="payne", phase="before-drain")
    lines = [l for l in o.out.splitlines() if "attendant cmd:" in l]
    assert len(lines) == 2 and all("--kubeconfig" not in l and "--context goldentooth-k3s" in l for l in lines if "kubectl" in l)
    assert any("only if a weirwood snapshot is still required; after the purge there should be none: ask the Works" in l for l in lines)
    assert "gt-etcd-snapshot" not in o.out and "[MANUAL] attendant.etcd_snapshot" not in o.out


def test_manual_lines_alone_never_make_exit_2(env, capsys):
    rc, o = env.pre(capsys, "--changes-empty-ok")
    assert rc == 0 and "[MANUAL] attendant.watchdog_alert" in o.out


def test_json_output(env, capsys):
    rc, o = env.pre(capsys, "--json", old=False)
    d = json.loads(o.out)
    assert d["exit"] == rc == 2 and any(r["status"] == "SKIP" for r in d["results"])
    assert {"id", "status", "actual", "expected", "stop", "cmds"} <= set(d["results"][0])


# ================================================================ postflight

class PostEnv:
    def __init__(self, env: Env, name="erenford", role="agent"):
        self.e, self.name, self.role = env, name, role
        env.who = name
        node_ = node(name, "10.4.0.14", cp=(role == "server"), cidr="10.42.4.0/24")
        env.new_nodes.append(node_)
        env.sync_nodes()
        env.put(f"new:get node {name} -o json", json.dumps(node_))
        env.put("new@https://10.4.0.14:6443:get --raw /readyz", "ok")
        env.put(f"new:get node {name} -o jsonpath={{.spec.podCIDR}}", "10.42.4.0/24")
        env.put(f"new:get pods -A --field-selector spec.nodeName={name} -o json", lst())
        unit = "k3s-agent" if role == "agent" else "k3s"
        other = "k3s" if role == "agent" else "k3s-agent"
        env.ssh(f"active_{unit}", "active\n")
        env.ssh(f"enabled_{unit}", "enabled\n")
        env.ssh(f"active_{other}", "inactive\n", rc=3)
        env.ssh("uptime", "431.20 1500.1\n")
        env.ssh("boots", " -1 " + "a" * 32 + " Mon\n  0 " + "b" * 32 + " Tue\n")
        env.put("old:get nodes -o json", lst(*[node(n, "1") for n in OLD_NAMES if n != name]))
        self.node = node_

    def run(self, capsys, *argv, step="4.3", old=False, today="2026-12-23"):
        a = ["--node", self.name, "--step", step, "--role", self.role, "--repo", str(self.e.repo),
             "--timeout", "0", "--interval", "0", "--expect-servers", "3" if self.role == "agent" else "4"]
        if old:
            a += ["--old-kubeconfig", str(self.e.old), "--old-nodes", str(len(OLD_NAMES) - 1)]
        capsys.readouterr()
        try:
            rc = POST.main(a + list(argv), today=date.fromisoformat(today))
        except SystemExit as e:
            rc = e.code
        return rc, capsys.readouterr().out


@pytest.fixture
def post_agent(env):
    return PostEnv(env)


def test_postflight_agent_clean_with_old_cluster(post_agent, capsys):
    rc, out = post_agent.run(capsys, old=True)
    assert rc == 0, out
    assert "containerd://2.3.8-k3s1.36" in out and "10.42.4.0/24" in out and "up 0.1 h; journal boots: 2" in out
    assert "attendant.cross_node" in out and "nodeName" in out and "attendant.hello" in out
    assert {verb_of(c) for c in post_agent.e.calls() if c.startswith(("new", "old"))} == {"get", "config"}


def test_postflight_without_old_cluster_exits_2(post_agent, capsys):
    rc, out = post_agent.run(capsys)
    assert rc == 2 and out.count("old cluster not checked") >= 2


def test_postflight_agent_with_control_plane_label_fails(post_agent, capsys):
    post_agent.node["metadata"]["labels"][L.CP_LABEL] = "true"
    post_agent.e.put("new:get node erenford -o json", json.dumps(post_agent.node))
    rc, out = post_agent.run(capsys)
    assert rc == 1 and status_of(out, "node.role_label") == "FAIL"


def test_postflight_server_needs_labels_and_four_etcd(env, capsys):
    p = PostEnv(env, "erenford", "server")
    rc, out = p.run(capsys, old=True)
    assert rc == 0 and status_of(out, "new.etcd_members") == "PASS", out
    rc, out = p.run(capsys, "--expect-servers", "3")
    assert status_of(out, "new.etcd_members") == "FAIL"


def test_postflight_node_never_appears_fails_after_timeout(env, capsys):
    p = PostEnv(env)
    env.put("new:get node erenford -o json", "Error from server (NotFound)", rc=1)
    rc, out = p.run(capsys)
    assert rc == 1 and "no node object after 0s" in out and status_of(out, "node.version") == "SKIP"


def test_postflight_polls_until_ready(env, capsys, monkeypatch):
    p = PostEnv(env)
    seen = {"n": 0}
    real = L.Ctx.kube

    def flaky(self, cluster, *k, **kw):
        if k[:3] == ("get", "node", "erenford") and "json" in k:
            seen["n"] += 1
            if seen["n"] < 3:
                return 1, "NotFound"
        return real(self, cluster, *k, **kw)

    monkeypatch.setattr(L.Ctx, "kube", flaky)
    rc, out = p.run(capsys, "--timeout", "5")
    assert status_of(out, "node.ready") == "PASS" and seen["n"] == 3


def test_postflight_not_ready_node(env, capsys):
    p = PostEnv(env)
    p.node["status"]["conditions"][0]["status"] = "False"
    env.put("new:get node erenford -o json", json.dumps(p.node))
    rc, out = p.run(capsys)
    assert rc == 1 and "not Ready" in out


def test_postflight_version_ip_cidr_unit_uu_watchdog(env, capsys):
    p = PostEnv(env)
    p.node["status"]["nodeInfo"]["kubeletVersion"] = "v1.35.0+k3s1"
    p.node["status"]["addresses"][0]["address"] = "10.4.0.99"
    env.put("new:get node erenford -o json", json.dumps(p.node))
    env.put("new:get node erenford -o jsonpath={.spec.podCIDR}", "")
    env.ssh("active_k3s-agent", "inactive\n", rc=3)
    env.ssh("ps", PS_QUIET + "  3000 4000 /usr/bin/python3 /usr/bin/unattended-upgrade\n")
    env.ssh("watchdog", "RuntimeWatchdogUSec=0\n")
    rc, out = p.run(capsys)
    for cid in ("node.version", "node.internal_ip", "node.pod_cidr", "svc.active_enabled", "svc.no_unattended_upgrade", "node.watchdog"):
        assert status_of(out, cid) == "FAIL", cid


def test_postflight_pod_not_running_and_both_units_active(env, capsys):
    p = PostEnv(env)
    env.put("new:get pods -A --field-selector spec.nodeName=erenford -o json", lst(
        {"metadata": {"name": "p", "ownerReferences": [{"kind": "DaemonSet"}]}, "status": {"phase": "Pending"}}))
    env.ssh("active_k3s", "active\n")
    rc, out = p.run(capsys)
    assert status_of(out, "node.pods_running") == "FAIL" and status_of(out, "svc.active_enabled") == "FAIL"


def test_postflight_crashlooping_pod_is_not_running(env, capsys):
    p = PostEnv(env)
    pod = lambda ready, phase="Running": {"metadata": {"name": "traefik-x", "ownerReferences": [{"kind": "ReplicaSet"}]},
                                          "status": {"phase": phase, "containerStatuses": [{"name": "c", "ready": ready}]}}
    env.put("new:get pods -A --field-selector spec.nodeName=erenford -o json", lst(pod(False)))
    rc, out = p.run(capsys)
    assert status_of(out, "node.pods_running") == "FAIL" and "containers not ready" in out
    env.put("new:get pods -A --field-selector spec.nodeName=erenford -o json", lst(pod(True), pod(False, "Succeeded")))
    rc, out = p.run(capsys)
    assert status_of(out, "node.pods_running") == "PASS"
    env.put("new:get pods -A --field-selector spec.nodeName=erenford -o json", lst({"metadata": {"name": "p"}, "status": {"phase": "Running"}}))
    rc, out = p.run(capsys)
    assert status_of(out, "node.pods_running") == "FAIL"


def test_postflight_hostname_is_a_gate(env, capsys):
    p = PostEnv(env)
    env.ssh("hostname", "other\n")
    rc, out = p.run(capsys)
    assert status_of(out, "node.hostname") == "FAIL" and status_of(out, "svc.active_enabled") == "SKIP" and rc == 1


def test_stale_or_unrenewed_kubevip_lease_stops(env, capsys):
    env.put("new:get lease -n kube-system plndr-cp-lock -o json", lease("jast", renew="2026-12-23T15:59:20.000000Z"))
    assert "stale" in stop(env, capsys, "new.kubevip_leases")
    env.put("new:get lease -n kube-system plndr-cp-lock -o json", lease("jast", renew="2026-12-23T15:59:31.000000Z"))   # 29 s <= 2 x 15
    rc, o = env.pre(capsys)
    assert status_of(o.out, "new.kubevip_leases") == "PASS"
    env.put("new:get lease -n kube-system plndr-cp-lock -o json", lease("jast", renew=None))
    assert "no usable renewTime" in stop(env, capsys, "new.kubevip_leases")
    env.put("new:get lease -n kube-system plndr-cp-lock -o json", lease("jast", renew="garbage"))
    stop(env, capsys, "new.kubevip_leases")


def test_postflight_leases_vip_and_cp_readyz(env, capsys):
    p = PostEnv(env)
    env.put("new:get lease -n kube-system plndr-svcs-lock -o json", lease(""))
    env.put("new@https://10.4.0.6:6443:get --raw /readyz", "no", rc=1)
    env.put("new@https://10.4.0.17:6443:get --raw /readyz", "[-]etcd failed", rc=1)
    rc, out = p.run(capsys)
    for cid in ("new.kubevip_leases", "new.api_vip", "new.control_plane_readyz"):
        assert status_of(out, cid) == "FAIL"


def test_postflight_old_count_and_node_still_in_old(env, capsys):
    p = PostEnv(env)
    env.put("old:get nodes -o json", lst(*[node(n, "1") for n in OLD_NAMES]))
    rc, out = p.run(capsys, old=True)
    assert status_of(out, "old.node_count") == "FAIL" and status_of(out, "old.node_absent") == "FAIL"


def test_postflight_wrong_context(env, capsys):
    p = PostEnv(env)
    env.put("new:config current-context", "talos-old\n")
    rc, out = p.run(capsys)
    assert rc == 1 and status_of(out, "new.context") == "FAIL"
    assert not [c for c in env.calls() if c.startswith("ssh")]


def test_postflight_refuses_other_steps_nodes(env, capsys):
    p = PostEnv(env)
    rc, out = p.run(capsys, step="4.4")
    assert rc == 1 and "not a step 4.4 node" in out


# ================================================================ parsers against the real repo files

def test_real_repo_contract():
    if not (REAL_REPO / "ansible/inventory.yml").exists():
        pytest.skip("not inside the cluster repo")
    pin = L.pin_version((REAL_REPO / "ansible/roles/k3s/defaults/main.yml").read_text())
    assert re.fullmatch(r"v\d+\.\d+\.\d+\+k3s\d+", pin)
    inv = L.parse_yaml_subset((REAL_REPO / "ansible/inventory.yml").read_text())
    hosts = L.all_hosts(inv)
    assert hosts["dalt"]["ansible_host"] == "10.4.0.13" and hosts["dalt"]["ansible_user"] == "nathan"
    assert set(L.group_hosts(inv, "k3s_servers")) >= {"dalt", "harlton", "jast"}
    assert L.group_hosts(inv, "k3s_servers")["dalt"]["k3s_role"] == "server"
    allyml = (REAL_REPO / "ansible/group_vars/all.yml").read_text()
    assert len(L.parse_macs(allyml)) == 12
    for n in ("dalt", "harlton", "jast"):
        assert L.reservation_ip(allyml, n) == hosts[n]["ansible_host"]


def test_yaml_subset_basics():
    t = L.parse_yaml_subset("all:\n  children:\n    a:\n      vars: {x: 1, flag: true}\n      hosts:\n        h1: {ansible_host: 1.2.3.4}  # c\n        h2:\n    b:\n      hosts: {}\n")
    assert L.all_hosts(t) == {"h1": {"x": "1", "flag": True, "ansible_host": "1.2.3.4"}, "h2": {"x": "1", "flag": True}}
    assert L.group_hosts(t, "b") == {}


def test_inventory_overlay_matches_ansible_merge_semantics():
    """ansible/inventory-4.3.yml merged over inventory.yml (like `ansible -i a -i b`) puts the three Talos Pi 4s in pi4 and k3s_agents."""
    if not (REAL_REPO / "ansible/inventory-4.3.yml").exists():
        pytest.skip("overlay not in this repo")
    base = L.parse_yaml_subset((REAL_REPO / "ansible/inventory.yml").read_text())
    over = L.parse_yaml_subset((REAL_REPO / "ansible/inventory-4.3.yml").read_text())
    # the base alone does not know them
    assert not {"erenford", "karstark", "lipps"} & set(L.all_hosts(base))
    inv = L.merge_inventory(base, over)
    assert set(L.group_hosts(inv, "k3s_agents")) == {"erenford", "karstark", "lipps"}
    assert {"erenford", "karstark", "lipps", "dalt"} <= set(L.group_hosts(inv, "pi4"))
    assert L.group_hosts(inv, "k3s_agents")["karstark"]["k3s_role"] == "agent"
    assert set(L.group_hosts(inv, "k3s_servers")) == {"dalt", "harlton", "jast"}
    hosts = L.all_hosts(inv)
    allyml = (REAL_REPO / "ansible/group_vars/all.yml").read_text()
    for n in ("erenford", "karstark", "lipps"):
        assert L.reservation_ip(allyml, n) == hosts[n]["ansible_host"], n
    # base untouched by the merge
    assert not {"erenford"} & set(L.all_hosts(base))
