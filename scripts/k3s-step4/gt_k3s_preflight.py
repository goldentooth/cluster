#!/usr/bin/env python3
"""Goldentooth step 4.3 / 4.4 / 4.5 preflight. READ-ONLY: kubectl get, fixed ssh read commands, changes.py list.

    python3 gt_k3s_preflight.py --node erenford --step 4.3 --phase before-drain [--old-kubeconfig PATH --old-nodes 14]
    python3 gt_k3s_preflight.py --node erenford --step 4.3 --phase before-join --change-id chg-... --old-kubeconfig PATH

Exit 0: every check passed. 1: a check failed or the call was refused (STOP). 2: nothing failed but something was
SKIPped (e.g. no old-cluster kubeconfig): that is not a pass. MANUAL lines are commands for the attendant, not run.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gt_k3s_lib as L  # noqa: E402
from gt_k3s_lib import Ctx, Out, Refused, fail, ok, skip, manual  # noqa: E402

R = L.Registry()
check = R.check


# ---- applicability helpers
def is_pi4(c): return c.node not in L.SEAWEED_NODES
def talos_now(c): return c.a.step == "4.3" and c.a.phase == "before-drain"          # still a Talos node: no ssh, no Ubuntu
def joining(c): return c.a.phase == "before-join"
def netbooted(c): return c.a.step == "4.3" and c.a.phase == "before-join" and not c.a.rejoin
def ssh_node(c): return not talos_now(c) and c.a.step in ("4.3", "4.4", "4.5")
def old_phase(c): return c.a.step in ("4.3", "4.4")
def expect_role(c): return "agent" if c.a.step == "4.3" else L.EXPECT_ROLE.get(c.node, "agent")


# ================================================================ gates (fatal: nothing else runs after a failed gate)

@check("gate.node", "node is allowed for this step now",
       "Do not proceed. Refused nodes are never worked on in this step (see the message); no command ran.", fatal=True)
def g_node(c: Ctx) -> Out:
    why = L.node_gate(c.a.step, c.node, c.today, c.a.weirwood_purge_verified)
    return fail(why) if why else ok(f"{c.node} is a step {c.a.step} node")


@check("gate.phase", "4.5 is run before-drain only (the reboot path drains; there is no card swap)",
       "Use --phase before-drain for 4.5.", fatal=True)
def g_phase(c: Ctx) -> Out:
    if c.a.step == "4.5" and c.a.phase != "before-drain":
        return fail(f"--phase {c.a.phase} is not meaningful for step 4.5")
    return ok(f"step {c.a.step}, phase {c.a.phase}")


@check("gate.date", "today is not Dec 27-29 2026 (Weirwood's analysis run); there is no override",
       "Do not touch the cluster. Wait until Dec 30.", fatal=True)
def g_date(c: Ctx) -> Out:
    good, why = L.window_gate(c.today)
    return ok(why) if good else fail(why)


@check("gate.weirwood_purge", "4.4/4.5 only on or after 2027-03-01, or with --weirwood-purge-verified DATE (2026-12-30 <= DATE <= today)",
       "Stop. Weirwood's snapshots live on SeaweedFS; 4.4 takes it all down. Do not work on any Pi 5 before the purge is verified.", fatal=True)
def g_purge(c: Ctx) -> Out:
    why = L.purge_gate(c.a.step, c.today, c.a.weirwood_purge_verified)
    return fail(why) if why else ok("not a Pi 5 step, or the purge date has passed or is verified")


@check("gate.seaweedfs_two_down", "no two SeaweedFS storage nodes (manderly, norcross, oakheart, payne) down at once",
       "Stop. Bring the other storage node back and let SeaweedFS recover (2 copies) before taking this one down.", fatal=True)
def g_seaweed(c: Ctx) -> Out:
    why = L.seaweed_gate(c.a.step, c.node, c.a.seaweedfs_down)
    return fail(why) if why else ok(f"down now (input): {','.join(c.a.seaweedfs_down) or 'none'}")


# ================================================================ change records

@check("changes.one_open", "no other goldentooth change open or overdue; with --change-id: exactly that one is open and names this node",
       "Stop. Another change is in progress (or yours is not open / does not name this node). Close or wait; do not stack changes.")
def c_changes(c: Ctx) -> Out:
    recs, problem = L.read_changes(c.a.changes_py, c.cmds)
    if recs is None:
        return fail(problem)
    if not recs:
        if c.a.changes_empty_ok:
            return ok("log is empty; accepted because of --changes-empty-ok")
        return skip(L.EMPTY_LOG_WHY)
    live = [ch for ch in recs if ch["system"].startswith("goldentooth") and ch["state"] in ("open", "overdue")]
    cid = c.a.change_id
    if cid is None:
        return fail(f"open: {[x['id'] for x in live]}") if live else ok("no goldentooth change open (no --change-id given)")
    others = [x["id"] for x in live if x["id"] != cid]
    if others:
        return fail(f"other change(s) open or overdue: {others}")
    mine = [x for x in recs if x["id"] == cid]
    if len(mine) != 1:
        return fail(f"{cid} is not in the change log")
    m = mine[0]
    if not m["system"].startswith("goldentooth"):
        return fail(f"{cid} is a change to {m['system']!r}, not goldentooth")
    if m["state"] != "open":
        return fail(f"{cid} is {m['state']}, it must be open")
    if c.node not in m["nodes"]:
        return fail(f"{cid} names {m['nodes']}, not {c.node}")
    return ok(f"{cid} is the one open change and names {c.node}")


# ================================================================ local files

@check("repo.pin", "ansible/roles/k3s/defaults/main.yml has k3s_version", "Fix the repo path (--repo) or the role.")
def c_pin(c: Ctx) -> Out:
    return ok(L.pin(c))


@check("inventory.groups", "node not in the wrong Ansible group (see message); site.yml's `hosts: pi5:pi4` never reaches a Talos node",
       "Stop. Fix ansible/inventory.yml in a PR first: a Talos node in pi4 would get the Ubuntu watchdog role; a node already in k3s_* would get k3s installed.")
def c_inv(c: Ctx) -> Out:
    inv = L.inventory(c)
    g = {n: L.group_hosts(inv, n) for n in ("pi4", "pi5", "k3s_servers", "k3s_agents")}
    where = [n for n, h in g.items() if c.node in h]
    want = expect_role(c)
    if c.a.step == "4.5":              # 4.4 already joined it: the inventory must have it in its role's group
        grp = "k3s_servers" if want == "server" else "k3s_agents"
        return ok(f"in {where}, expected role {want}") if c.node in g[grp] else fail(f"{c.node} should be in {grp} after 4.4; in: {where or 'none'}")
    if c.a.phase == "before-drain":
        return fail(f"{c.node} is already in {where} in the inventory but still runs on the old cluster (site.yml would configure it)") if (
            (where and is_pi4(c) and c.a.step == "4.3") or any(w.startswith("k3s") for w in where)) else ok(f"not in k3s_* groups (in: {where or 'none'})")
    if is_pi4(c) and "pi4" not in where:
        return fail(f"{c.node} is not in the pi4 group (the Ubuntu watchdog role would not reach it)")
    if c.a.step == "4.3" and c.node in g["k3s_servers"]:
        return fail(f"{c.node} is in k3s_servers; step 4.3 joins agents")
    in_role = c.node in g["k3s_servers" if want == "server" else "k3s_agents"]
    in_other = c.node in g["k3s_agents" if want == "server" else "k3s_servers"]
    if in_other:
        return fail(f"{c.node} is in the wrong k3s group (expected {want}): {where}")
    if not in_role and not c.a.rejoin:
        return fail(f"{c.node} is not in k3s_{want}s in the inventory yet (before-join needs it there); in: {where or 'none'}")
    return ok(f"in {where}, expected role {want}")


@check("inventory.ip", "inventory ansible_host equals the DHCP reservation derived from goldentooth_pi4_macs (best effort)",
       "Stop. The inventory IP is wrong or the reservation changed: fix before Ansible targets a different machine.",
       when=lambda c: is_pi4(c) and c.a.phase == "before-join")
def c_ip(c: Ctx) -> Out:
    inv = L.all_hosts(L.inventory(c))
    have = (inv.get(c.node) or {}).get("ansible_host")
    want = L.reservation_ip(c.read_repo("ansible/group_vars/all.yml"), c.node)
    if not have:
        return fail(f"{c.node} has no ansible_host in the inventory")
    if want is None:
        return skip("reservation could not be derived from the table comment; compare by hand")
    return ok(f"{have}") if have == want else fail(f"inventory {have}, reservation table says {want}")


# ================================================================ new cluster

@check("new.context", f"`kubectl config current-context` is exactly {L.NEW_CONTEXT}",
       "Stop. Switch context (kubectl config use-context goldentooth-k3s) and rerun; never work with another context active.", fatal=True)
def n_ctx(c: Ctx) -> Out:
    return L.c_context(c)


@check("new.api_vip", f"https://{L.API_VIP}:6443/readyz answers ok", "Stop. The API address is not answering; fix kube-vip before anything joins.", requires=("new.context",))
def n_vip(c: Ctx) -> Out:
    return L.c_vip(c)


@check("new.nodes_ready", "every existing node Ready", "Stop. Heal the new cluster first.", requires=("new.context",))
def n_ready(c: Ctx) -> Out:
    return L.c_nodes_ready(c)


@check("new.control_planes", "3 nodes with the control-plane (and etcd) label", "Stop. etcd must have 3 members before and after.", requires=("new.context",))
def n_cp(c: Ctx) -> Out:
    return L.c_cp_count(c, c.a.expect_servers or 3)


@check("new.version", "every node's kubelet version == k3s_version in the role", "Stop. Version drift: align the pin or the node first.", requires=("new.context", "repo.pin"))
def n_ver(c: Ctx) -> Out:
    return L.c_versions(c)


@check("new.kubevip_leases", "plndr-cp-lock and plndr-svcs-lock exist and are held by a control-plane node", "Stop. The API/service VIP has no leader.", requires=("new.context",))
def n_lease(c: Ctx) -> Out:
    return L.c_leases(c)


@check("new.node_absent", "no node object named for this node in the new cluster (4.3, 4.4); present and Ready for 4.5",
       "Stop. A stale node object would take over the join: investigate (and, with --rejoin, confirm it is the intended rejoin).", requires=("new.context",))
def n_absent(c: Ctx) -> Out:
    mine = [n for n in L.new_nodes(c) if n["metadata"]["name"] == c.node]
    if c.a.step == "4.5":
        if not mine:
            return fail(f"{c.node} is not in the new cluster: 4.5 comes after 4.4")
        return ok("present and Ready") if L.kubectl_lines_ready(mine[0]) else fail("present but not Ready")
    if not mine:
        return ok(f"{c.node} is not in the new cluster")
    return ok("exists; --rejoin given") if c.a.rejoin else fail(f"{c.node} already exists in the new cluster (Ready={L.kubectl_lines_ready(mine[0])})")


@check("new.seaweed_others", "the other three SeaweedFS storage nodes are Ready and schedulable in the new cluster (4.5)",
       "Stop. Do not reboot a second storage node.", when=lambda c: c.a.step == "4.5", requires=("new.context",))
def n_sw(c: Ctx) -> Out:
    bad = [n["metadata"]["name"] for n in L.new_nodes(c)
           if n["metadata"]["name"] in L.SEAWEED_NODES and n["metadata"]["name"] != c.node
           and (not L.kubectl_lines_ready(n) or n.get("spec", {}).get("unschedulable"))]
    return fail(f"not Ready or cordoned: {bad}") if bad else ok("other storage nodes Ready and schedulable (those present)")


# ================================================================ the node itself (ssh, read-only)

@check("node.reach", "ssh answers (BatchMode, 8 s)", "Stop. Not reachable: wrong IP, no netboot yet, or ssh key/host-key mismatch (see README).", when=ssh_node, fatal=False)
def s_reach(c: Ctx) -> Out:
    rc, out = c.ssh("reach")
    return ok(f"ssh {c.host}") if rc == 0 else fail(f"ssh rc {rc}: {out.strip()[:150]}")


S = ("node.reach",)


@check("node.hostname", "hostname == node name (fatal: a wrong machine ends the run)", "Stop. This is not the machine you think it is (card named it wrong? MAC not in goldentooth_pi4_macs?).", when=ssh_node, requires=S, fatal=True)
def s_host(c: Ctx) -> Out:
    return L.c_hostname(c)


@check("node.os", "/etc/os-release VERSION_ID is 26.04 (4.3), 25.10 (4.4/4.5 Pi 5s before their upgrade)", "Stop. Wrong image.", when=ssh_node, requires=S)
def s_os(c: Ctx) -> Out:
    rc, out = c.ssh("osrel")
    m = re.search(r'^VERSION_ID="?([\d.]+)"?', out, re.M)
    want = c.a.expect_os or L.EXPECT_OS[c.a.step]
    ubuntu = re.search(r"^ID=ubuntu", out, re.M)
    if rc != 0 or not m or not ubuntu:
        return fail(f"not Ubuntu / unreadable: {out[:100]!r}")
    return ok(f"Ubuntu {m.group(1)}") if m.group(1) == want else fail(f"Ubuntu {m.group(1)}, expected {want}")


@check("node.watchdog", "RuntimeWatchdogUSec is non-zero (15s)", "Stop. Run the watchdog role (site.yml --limit node) first.", when=ssh_node, requires=S)
def s_wd(c: Ctx) -> Out:
    return L.c_watchdog(c)


@check("node.clock", "NTPSynchronized=yes", "Stop. TLS and etcd need a correct clock; wait for sync.", when=ssh_node, requires=S)
def s_clock(c: Ctx) -> Out:
    return L.c_clock(c)


@check("node.disk", "free space on / >= 5 GB", "Stop. Free space first (k3s image pulls, logs).", when=ssh_node, requires=S)
def s_disk(c: Ctx) -> Out:
    rc, out = c.ssh("disk")
    nums = re.findall(r"^\s*(\d+)\s*$", out, re.M)
    if rc != 0 or not nums:
        return fail(f"df unreadable: {out[:100]!r}")
    gb = int(nums[0]) / 1e9
    return ok(f"{gb:.1f} GB free") if gb >= 5 else fail(f"{gb:.1f} GB free")


@check("node.pkg_locks", "no apt/dpkg process holding the lock; a running unattended-upgrade is reported (the k3s role stops it)",
       "Stop. Wait for apt/dpkg to finish. (A first-boot unattended-upgrade can run about two hours on SD: the role stops it itself.)", when=ssh_node, requires=S)
def s_locks(c: Ctx) -> Out:
    rc, out = c.ssh("ps")
    if rc != 0:
        return fail(f"ps failed: {out[:100]}")
    uu, other = L.package_holders(out)
    if other:
        return fail(f"apt/dpkg running: {other}")
    return ok("unattended-upgrade is running: " + "; ".join(uu) + " (the k3s role stops it before installing)") if uu else ok("no apt, dpkg or unattended-upgrade run")


@check("node.ip", "eth0 has the inventory ansible_host address", "Stop. The reservation is not what the inventory says.", when=lambda c: ssh_node(c) and joining(c), requires=S)
def s_ip(c: Ctx) -> Out:
    return L.c_ip_matches_inventory(c)


@check("node.mac", "eth0 MAC is in goldentooth_pi4_macs and maps to this node's name", "Stop. Wrong card, wrong Pi, or the table is stale (add the MAC in the cluster repo).",
       when=lambda c: ssh_node(c) and is_pi4(c), requires=S)
def s_mac(c: Ctx) -> Out:
    macs = L.parse_macs(c.read_repo("ansible/group_vars/all.yml"))
    rc, out = c.ssh("mac")
    mac = out.strip().lower()
    if rc != 0:
        return fail(f"cannot read the MAC: {out[:100]}")
    got = macs.get(mac)
    return ok(f"{mac} -> {got}") if got == c.node else fail(f"{mac} maps to {got!r} in goldentooth_pi4_macs")


@check("node.kubelet_inactive", "`systemctl is-active kubelet` is not active (a Talos or old kubelet would fight k3s)", "Stop. kubelet still running: stop and disable it (4.4 step 3) first.",
       when=lambda c: ssh_node(c) and joining(c), requires=S)
def s_kubelet(c: Ctx) -> Out:
    rc, out = c.ssh("kubelet")           # a missing unit prints `inactive` with rc 4; stdout decides
    st = (out.strip().splitlines() or [""])[0]
    if rc not in (0, 3, 4):
        return fail(f"ssh rc {rc}: {st[:100]}")
    if st in ("inactive", "failed", "unknown"):
        return ok(f"kubelet: {st} (rc {rc})")
    return fail(f"kubelet is {st or 'unreadable'}")


@check("node.no_k3s_yet", "no /usr/local/bin/k3s yet (or one at the pinned version)", "Stop. A different k3s is installed: remove it or align the pin.",
       when=lambda c: ssh_node(c) and joining(c), requires=S + ("repo.pin",))
def s_k3sbin(c: Ctx) -> Out:
    rc, out = c.ssh("k3sbin")
    if rc == 127 or "No such file" in out:
        return ok("not installed yet")
    want = L.pin(c)
    m = re.search(r"k3s version (\S+)", out)
    return ok(f"installed at the pin {want}") if m and m.group(1) == want else fail(f"installed: {out.strip()[:80]!r}; pin {want}")


# ================================================================ old cluster (SKIP without --old-kubeconfig)

def old_gate(c: Ctx) -> Out | None:
    if not c.a.old_kubeconfig:
        return skip("old cluster not checked")
    return None


def old_check(id, expected, stop, requires=(), when=old_phase):
    def deco(fn):
        def wrapped(c: Ctx) -> Out:
            s = old_gate(c)
            if s:
                return s
            if id != "old.identity":
                who = o_ident(c)
                if who.status != L.PASS:
                    return fail(f"not trusted: {who.actual}")
            return fn(c)
        wrapped.__name__ = fn.__name__
        return R.check(id, expected, stop, when=when, requires=requires)(wrapped)
    return deco


def old_nodes(c: Ctx) -> list[dict]:
    return c.kube_json("old", "get", "nodes")["items"]


def o_ident(c: Ctx) -> Out:
    names = {n["metadata"]["name"] for n in old_nodes(c)}
    return ok(f"{len(names)} nodes, control planes {','.join(L.OLD_CPS)} present") if set(L.OLD_CPS) <= names else fail(
        f"control planes not found among {sorted(names)[:6]}...")


old_check("old.identity", "the old kubeconfig is really the old cluster (has allyrion, bettley, cargyll) and is not the new one",
          "Stop. Wrong kubeconfig: you may be pointed at the new cluster.")(o_ident)


@old_check("old.node_state", "before-drain: node exists, Ready, schedulable. before-join: cordoned (Unschedulable) or already deleted",
           "Stop. before-join: drain it and delete the node object first (attended 4.1 pattern, no talosctl).")
def o_node(c: Ctx) -> Out:
    mine = [n for n in old_nodes(c) if n["metadata"]["name"] == c.node]
    if c.a.phase == "before-drain":
        if not mine:
            return fail(f"{c.node} is not in the old cluster")
        n = mine[0]
        return ok("Ready and schedulable") if L.kubectl_lines_ready(n) and not n["spec"].get("unschedulable") else fail("not Ready, or already cordoned")
    if not mine:
        return ok("node object already deleted")
    n = mine[0]
    return ok("cordoned") if n["spec"].get("unschedulable") else fail("still schedulable: drain and cordon first")


@old_check("old.pods", "before-join: no non-DaemonSet pod left on the node. before-drain: pods on it are only listed",
           "Stop. A pod is still on the node; finish the drain (nothing is pinned to it).")
def o_pods(c: Ctx) -> Out:
    items = c.kube_json("old", "get", "pods", "-A", "--field-selector", f"spec.nodeName={c.node}")["items"]
    live = [p for p in items if p.get("status", {}).get("phase") not in ("Succeeded", "Failed")
            and not any(o.get("kind") == "DaemonSet" for o in p["metadata"].get("ownerReferences", []))]
    names = [f"{p['metadata']['namespace']}/{p['metadata']['name']}" for p in live]
    if c.a.phase == "before-drain":
        return ok(f"{len(names)} non-DaemonSet pods will be evicted: {names[:8]}")
    return fail(f"{len(names)} left: {names[:8]}") if names else ok("none left")


@old_check("old.pv_affinity", "no PersistentVolume has nodeAffinity naming this node", "Stop. A volume is pinned to it (Weirwood/SeaweedFS/Longhorn path): this node waits for step 5.")
def o_pv(c: Ctx) -> Out:
    pinned = []
    for pv in c.kube_json("old", "get", "pv")["items"]:
        terms = ((pv.get("spec", {}).get("nodeAffinity") or {}).get("required") or {}).get("nodeSelectorTerms", [])
        if any(c.node in (e.get("values") or []) for t in terms for e in t.get("matchExpressions", [])):
            pinned.append(pv["metadata"]["name"])
    return fail(f"pinned PVs: {pinned}") if pinned else ok("none")


@old_check("old.pvc_selected_node", "no PVC has volume.kubernetes.io/selected-node == this node (local-path claims)", "Stop. A local-path claim is bound to the node.")
def o_pvc(c: Ctx) -> Out:
    hit = [f"{p['metadata']['namespace']}/{p['metadata']['name']}" for p in c.kube_json("old", "get", "pvc", "-A")["items"]
           if p["metadata"].get("annotations", {}).get("volume.kubernetes.io/selected-node") == c.node]
    return fail(f"claims: {hit}") if hit else ok("none")


@old_check("old.others_ready", "all other old-cluster nodes Ready", "Stop. The old cluster is not healthy; do not shrink it.")
def o_others(c: Ctx) -> Out:
    bad = [n["metadata"]["name"] for n in old_nodes(c) if n["metadata"]["name"] != c.node and not L.kubectl_lines_ready(n)]
    return fail(f"not Ready: {bad}") if bad else ok("all other nodes Ready")


@old_check("old.node_count", "node count equals --old-nodes N", "Stop. The count is not what the last change left; someone changed it.")
def o_count(c: Ctx) -> Out:
    if c.a.old_nodes is None:
        return skip("give --old-nodes N to compare the count")
    n = len(old_nodes(c))
    return ok(f"{n} nodes") if n == c.a.old_nodes else fail(f"{n} nodes, expected {c.a.old_nodes}")


@old_check("old.flux", "every Flux Kustomization Ready=True", "Stop. Flux is not reconciled; the old cluster must be quiet first.")
def o_flux(c: Ctx) -> Out:
    ks = c.kube_json("old", "get", "kustomizations.kustomize.toolkit.fluxcd.io", "-A")["items"]
    bad = [k["metadata"]["name"] for k in ks if not any(x.get("type") == "Ready" and x.get("status") == "True" for x in k.get("status", {}).get("conditions", []))]
    return fail(f"not Ready: {bad}") if bad or not ks else ok(f"{len(ks)} Kustomizations Ready")


@old_check("old.seaweed_down", "no SeaweedFS storage node NotReady or cordoned in the old cluster besides this one", "Stop. Another storage node is already down.",
           when=lambda c: c.a.step == "4.4")
def o_sw(c: Ctx) -> Out:
    bad = [n["metadata"]["name"] for n in old_nodes(c) if n["metadata"]["name"] in L.SEAWEED_NODES and n["metadata"]["name"] != c.node
           and (not L.kubectl_lines_ready(n) or n["spec"].get("unschedulable"))]
    return fail(f"storage nodes down or cordoned: {bad}") if bad else ok("none")


@old_check("old.node_gone", "the node is no longer in the old cluster (4.5)", "Stop. It is still in the old cluster: 4.4 is not finished.", when=lambda c: c.a.step == "4.5")
def o_gone(c: Ctx) -> Out:
    return fail("still in the old cluster") if any(n["metadata"]["name"] == c.node for n in old_nodes(c)) else ok("gone")


# ================================================================ attendant commands (printed, never run)

OLDK = "--kubeconfig <old-kubeconfig>"


@check("attendant.watchdog_alert", "only the Watchdog alert is firing", "Stop. Another alert fires: read it before working.", when=old_phase)
def m_alert(c: Ctx) -> Out:
    return manual(f"kubectl {OLDK} get --raw /api/v1/namespaces/monitoring/services/monitoring-kube-prometheus-alertmanager:9093/proxy/api/v2/alerts"
                  " | python3 -c \"import json,sys; print([a['labels']['alertname'] for a in json.load(sys.stdin) if a['status']['state']=='active'])\"")


@check("attendant.weirwood_snapshot", "a fresh weirwood snapshot job succeeded before any work touching inchfield or SeaweedFS",
       "Stop. 4.4: no snapshot, no work. 4.5: only if a snapshot is still required (see the command's note).", when=lambda c: c.a.step in ("4.4", "4.5"))
def m_snap(c: Ctx) -> Out:
    if c.a.step == "4.5":
        k = f"kubectl --context {L.NEW_CONTEXT}"
        return manual(f"only if a weirwood snapshot is still required; after the purge there should be none: ask the Works. If it is: "
                      f"{k} -n weirwood create job weirwood-backup-manual-$(date +%m%d%H%M) --from=cronjob/weirwood-backup"
                      f"  # then: {k} -n weirwood wait --for=condition=complete --timeout=120s job/<that job>")
    return manual(f"kubectl {OLDK} -n weirwood create job weirwood-backup-manual-$(date +%m%d%H%M) --from=cronjob/weirwood-backup"
                  f"  # then: kubectl {OLDK} -n weirwood wait --for=condition=complete --timeout=120s job/<that job>")


@check("attendant.seaweedfs_health", "SeaweedFS shows every volume with 2 copies, all four storage nodes up, before taking one down",
       "Stop. Do not take a storage node down while a volume has one copy.", when=lambda c: c.a.step in ("4.4", "4.5"))
def m_sw(c: Ctx) -> Out:
    k = f"--context {L.NEW_CONTEXT}" if c.a.step == "4.5" else OLDK          # 4.5: SeaweedFS already runs in the new cluster
    return manual(f"kubectl {k} -n seaweedfs exec <master-pod> -- sh -c 'echo volume.list | weed shell'   # namespace/pod names per the gitops repo")


@check("attendant.etcd_snapshot", "a fresh etcd snapshot of the old cluster (4.4 item 1), taken by lefford's service", "Stop. No snapshot, no crossover.", when=lambda c: c.a.step == "4.4")
def m_etcd(c: Ctx) -> Out:
    return manual("on lefford: sudo systemctl start gt-etcd-snapshot.service   # then check its journal; agents have no talosctl")


def build_parser():
    ap = L.Parser(description=__doc__.split("\n")[0], formatter_class=L.argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    L.add_common_args(ap, ["4.3", "4.4", "4.5"])
    ap.add_argument("--phase", required=True, choices=["before-drain", "before-join"])
    ap.add_argument("--change-id")
    ap.add_argument("--changes-empty-ok", action="store_true", help="accept a change log with no record at all (otherwise SKIP: it may be the wrong log)")
    ap.add_argument("--changes-py", help="path of infra/changes/changes.py (or env GT_CHANGES_PY)")
    ap.add_argument("--rejoin", action="store_true", help="the node already exists in the new cluster and this is the intended rejoin")
    ap.add_argument("--expect-os", help="override the expected VERSION_ID")
    return ap


def main(argv=None, today=None) -> int:
    a = build_parser().parse_args(argv)
    if a.change_id is not None and not re.fullmatch(r"chg-[0-9a-z-]{4,40}", a.change_id):
        print("REFUSED: --change-id must look like chg-YYYYMMDD-HHMM-xxxx", file=sys.stderr)
        return 1
    ctx = Ctx(a, today=today)
    bad = L.validate_ssh_target(ctx)
    if bad:
        print(f"REFUSED: {bad}", file=sys.stderr)
        return 1
    if a.step == "4.3" and a.phase == "before-drain":
        ctx.notes.append(f"{a.node} is a Talos node with no ssh: the node.* checks are not run (and the node is never contacted); they run with --phase before-join")
    if not a.old_kubeconfig:
        ctx.notes.append("old cluster not checked (no --old-kubeconfig): every old.* check is SKIP, so the exit status cannot be 0")
    return L.finish(R, ctx, f"Goldentooth preflight: step {a.step}, {a.node}, {a.phase}, today {ctx.today}",
                    {"node": a.node, "step": a.step, "phase": a.phase, "today": str(ctx.today)})


if __name__ == "__main__":
    raise SystemExit(main())
