#!/usr/bin/env python3
"""Goldentooth step 4.2-4.5 postflight: did the join work? READ-ONLY (kubectl get, fixed ssh read commands).

    python3 gt_k3s_postflight.py --node erenford --step 4.3 --role agent [--old-kubeconfig PATH --old-nodes 13]
    python3 gt_k3s_postflight.py --node harlton --step 4.2 --role server --expect-servers 3

Exit codes as the preflight: 0 all pass, 1 any failure, 2 passed with skips (never a clean pass).
It runs nothing that changes the cluster. The cross-node pod test and the hello check are printed for the attendant.
"""
from __future__ import annotations

import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gt_k3s_lib as L  # noqa: E402
from gt_k3s_lib import Ctx, Out, fail, ok, skip, manual  # noqa: E402

R = L.Registry()
check = R.check
POST_OS = {"4.2": "26.04", "4.3": "26.04", "4.4": "25.10", "4.5": "26.04"}


def unit(c: Ctx) -> str:
    return "k3s-agent" if c.a.role == "agent" else "k3s"


def get_node(c: Ctx) -> dict | None:
    rc, out = c.kube("new", "get", "node", c.node, "-o", "json")
    return L.parse_json(out) if rc == 0 else None


@check("gate.node", "node is a node of this step", "Do not proceed: wrong node for this step; no command ran.", fatal=True)
def g_node(c: Ctx) -> Out:
    why = L.node_gate(c.a.step, c.node, c.today, None)
    return fail(why) if why else ok(f"{c.node} belongs to step {c.a.step}")


@check("gate.date", "today is not Dec 27-29 2026 (Weirwood's analysis run); there is no override",
       "Leave the cluster alone until Dec 30.", fatal=True)
def g_date(c: Ctx) -> Out:
    good, why = L.window_gate(c.today)
    return ok(why) if good else fail(why)


@check("gate.weirwood_purge", "4.4/4.5 only on or after 2027-03-01, or with --weirwood-purge-verified DATE (2026-12-30 <= DATE <= today)",
       "Stop: no Pi 5 work, not even a look over ssh, before the purge is verified.", fatal=True)
def g_purge(c: Ctx) -> Out:
    why = L.purge_gate(c.a.step, c.today, c.a.weirwood_purge_verified)
    return fail(why) if why else ok("not a Pi 5 step, or the purge date has passed or is verified")


@check("new.context", f"active kubectl context is exactly {L.NEW_CONTEXT}", "Stop. Switch to goldentooth-k3s and rerun.", fatal=True)
def n_ctx(c: Ctx) -> Out:
    return L.c_context(c)


@check("node.ready", "node object appears and is Ready within --timeout (polled)", "Stop. It did not become Ready: read the node's `journalctl -u k3s-agent`; roll back by stopping k3s on it.",
       requires=("new.context",))
def n_ready(c: Ctx) -> Out:
    last = {"n": None, "why": "no such node"}

    def probe() -> bool:
        c.memo.clear()                                  # a fresh read each round
        n = get_node(c)
        last["n"] = n
        return bool(n) and L.kubectl_lines_ready(n)

    start = time.monotonic()
    good = L.poll(probe, c.a.timeout, c.a.interval)
    waited = time.monotonic() - start
    if good:
        c.memo["node"] = last["n"]
        return ok(f"Ready after {waited:.0f}s")
    return fail(f"{'not Ready' if last['n'] else 'no node object'} after {c.a.timeout:.0f}s")


def mynode(c: Ctx) -> dict:
    return c.memo["node"]


N = ("node.ready",)


@check("node.role_label", "agent: no control-plane label. server: control-plane and etcd labels", "Stop. The node joined in the wrong role.", requires=N)
def n_role(c: Ctx) -> Out:
    lab = mynode(c)["metadata"].get("labels", {})
    cp, et = L.CP_LABEL in lab, L.ETCD_LABEL in lab
    if c.a.role == "agent":
        return fail("agent has control-plane/etcd labels") if cp or et else ok("agent: no control-plane label")
    return ok("server: control-plane + etcd") if cp and et else fail(f"server missing labels (control-plane={cp}, etcd={et})")


@check("node.version", "kubelet version == k3s_version in the role", "Stop. Wrong binary: reinstall at the pin.", requires=N)
def n_ver(c: Ctx) -> Out:
    want, got = L.pin(c), mynode(c)["status"]["nodeInfo"]["kubeletVersion"]
    return ok(got) if got == want else fail(f"{got}, pin {want}")


@check("node.containerd", "a containerd version is reported (printed for the record)", "Stop. The runtime did not register.", requires=N)
def n_cd(c: Ctx) -> Out:
    v = mynode(c)["status"]["nodeInfo"].get("containerRuntimeVersion", "")
    return ok(v) if v.startswith("containerd://") else fail(f"runtime {v!r}")


@check("node.internal_ip", "InternalIP == ansible_host in the inventory", "Stop. node-ip is wrong: pods cross the wrong interface.", requires=N)
def n_ip(c: Ctx) -> Out:
    want = (L.all_hosts(L.inventory(c)).get(c.node) or {}).get("ansible_host")
    got = L.node_ip(mynode(c))
    return ok(got) if want and got == want else fail(f"node says {got!r}, inventory {want!r}")


@check("node.pod_cidr", "flannel gave the node a podCIDR (spec.podCIDR)", "Stop. No pod network on this node.", requires=N)
def n_cidr(c: Ctx) -> Out:
    rc, out = c.kube("new", "get", "node", c.node, "-o", "jsonpath={.spec.podCIDR}")
    return ok(out.strip()) if rc == 0 and re.fullmatch(r"\d+\.\d+\.\d+\.\d+/\d+", out.strip()) else fail(f"podCIDR {out.strip()[:60]!r}")


@check("node.pods_running", "every existing pod on the node is Running with ready containers (or Completed); a fresh agent may have none (servicelb is off)",
       "Stop. A pod on the node is not Running.", requires=N)
def n_pods(c: Ctx) -> Out:
    items = c.kube_json("new", "get", "pods", "-A", "--field-selector", f"spec.nodeName={c.node}")["items"]
    def good(p):
        st = p["status"]
        if st.get("phase") == "Succeeded":
            return True
        cs = st.get("containerStatuses") or []
        return st.get("phase") == "Running" and bool(cs) and all(x.get("ready") for x in cs)

    bad = [f"{p['metadata']['name']}={p['status'].get('phase')}{'' if good(p) else ' (containers not ready)'}" for p in items if not good(p)]
    kinds = sorted({(p["metadata"].get("ownerReferences") or [{"kind": "static"}])[0]["kind"] for p in items})
    return fail(f"not Running: {bad}") if bad else ok(f"{len(items)} pods on the node, all Running or Completed (owners: {kinds or 'none'})")


@check("node.hostname", "hostname == node name (fatal: a wrong machine ends the run)", "Stop. This is not the machine you think it is.", fatal=True)
def s_host(c: Ctx) -> Out:
    return L.c_hostname(c)


@check("svc.active_enabled", "the k3s unit (k3s-agent / k3s) is active and enabled, the other one is not active", "Stop. Start or enable the unit, or remove the wrong one.")
def s_unit(c: Ctx) -> Out:
    me, other = unit(c), ("k3s" if unit(c) == "k3s-agent" else "k3s-agent")
    rc_a, a = c.ssh(f"active_{me}")
    rc_e, e = c.ssh(f"enabled_{me}")
    rc_o, o = c.ssh(f"active_{other}")
    if a.strip() != "active" or e.strip() != "enabled":
        return fail(f"{me}: {a.strip()} / {e.strip()}")
    return fail(f"{other} is also active") if o.strip() == "active" else ok(f"{me} active and enabled; {other}: {o.strip()}")


@check("svc.no_unattended_upgrade", "no unattended-upgrade run and no other apt/dpkg holder", "Stop. Wait or stop it (`pkill -TERM -f '^/usr/bin/python3 /usr/bin/unattended-upgrade$'`, attended).")
def s_uu(c: Ctx) -> Out:
    rc, out = c.ssh("ps")
    if rc != 0:
        return fail(f"ps failed: {out[:100]}")
    uu, other = L.package_holders(out)
    return fail(f"running: unattended-upgrade {uu} {other}") if uu or other else ok("none")


@check("node.watchdog", "RuntimeWatchdogUSec still non-zero", "Stop. Re-run the watchdog role.")
def s_wd(c: Ctx) -> Out:
    return L.c_watchdog(c)


@check("node.os", "VERSION_ID per step (26.04; Pi 5s 25.10 until 4.5)", "Stop. Wrong image.")
def s_os(c: Ctx) -> Out:
    rc, out = c.ssh("osrel")
    m = re.search(r'^VERSION_ID="?([\d.]+)"?', out, re.M)
    want = POST_OS[c.a.step]
    return ok(m.group(1)) if rc == 0 and m and m.group(1) == want else fail(f"{m.group(1) if m else out[:60]!r}, expected {want}")


@check("node.uptime", "uptime and boot count printed (a reboot test reads these before and after)", "Stop. Could not read uptime.")
def s_up(c: Ctx) -> Out:
    rc, out = c.ssh("uptime")
    m = re.match(r"([\d.]+) ", out)
    if rc != 0 or not m:
        return fail(f"cannot read: {out[:80]}")
    rc2, boots = c.ssh("boots")
    n = len([l for l in boots.splitlines() if re.match(r"\s*-?\d+ [0-9a-f]{32}", l)]) if rc2 == 0 else None
    return ok(f"up {float(m.group(1)) / 3600:.1f} h; journal boots: {n if n is not None else 'unreadable'}")


@check("new.nodes_ready", "every node in the new cluster Ready", "Stop. Another node is NotReady.", requires=("new.context",))
def n_all(c: Ctx) -> Out:
    c.memo.pop(("new", ("get", "nodes")), None)
    return L.c_nodes_ready(c)


@check("new.etcd_members", "number of control-plane+etcd nodes == --expect-servers (agent: 3; server: 4 mid-swap, 3 after the Pi 4 server is removed)",
       "Stop. etcd membership is not what the step planned.", requires=("new.context",))
def n_etcd(c: Ctx) -> Out:
    return L.c_cp_count(c, c.a.expect_servers or (3 if c.a.role == "agent" else 4))


@check("new.kubevip_leases", "plndr-cp-lock and plndr-svcs-lock still have holders", "Stop. The VIP lost its leader.", requires=("new.context",))
def n_lease(c: Ctx) -> Out:
    return L.c_leases(c)


@check("new.api_vip", f"{L.API_VIP}:6443 /readyz ok", "Stop. The API address does not answer.", requires=("new.context",))
def n_vip(c: Ctx) -> Out:
    return L.c_vip(c)


@check("new.control_plane_readyz", "each control-plane node's own https://IP:6443/readyz answers ok", "Stop. A server's API is not ready.", requires=("new.context",))
def n_cpz(c: Ctx) -> Out:
    bad, good = [], []
    for n in L.new_nodes(c):
        if L.is_cp(n):
            rc, out = L.run_readyz(c, L.node_ip(n))
            (good if rc == 0 and out.strip() == "ok" else bad).append(n["metadata"]["name"])
    return fail(f"not ok: {bad}") if bad or not good else ok(f"ok: {good}")


def old_skip(c: Ctx) -> Out | None:
    return None if c.a.old_kubeconfig else skip("old cluster not checked")


@check("old.node_count", "old cluster node count == --old-nodes N", "Stop. Old cluster size is not what the plan says.")
def o_count(c: Ctx) -> Out:
    if (s := old_skip(c)):
        return s
    if c.a.old_nodes is None:
        return skip("give --old-nodes N")
    items = c.kube_json("old", "get", "nodes")["items"]
    return ok(f"{len(items)} nodes") if len(items) == c.a.old_nodes else fail(f"{len(items)} nodes, expected {c.a.old_nodes}")


@check("old.node_absent", "this node is not in the old cluster any more", "Stop. Two clusters think they own it.")
def o_absent(c: Ctx) -> Out:
    if (s := old_skip(c)):
        return s
    return fail("still in the old cluster") if any(n["metadata"]["name"] == c.node for n in c.kube_json("old", "get", "nodes")["items"]) else ok("absent")


@check("attendant.hello", "'<node> is up' arrived on the phone (ntfy via lefford); the script has no access to it", "Stop. The card's hello did not arrive: check lefford's relay.")
def m_hello(c: Ctx) -> Out:
    return manual(f"look at the phone for '{c.node} is up' after the last boot (nothing to run)")


@check("attendant.cross_node", "a pod on the node reaches coredns (on another node) by Service IP and DNS; this creates a pod, so the attendant runs it inside the change record",
       "Stop. Pod networking across nodes is broken (flannel/vxlan, UDP 8472).")
def m_cross(c: Ctx) -> Out:
    return manual(f"kubectl --context {L.NEW_CONTEXT} run gt-xnode-{c.node} --rm -i --restart=Never --image=busybox:1.37 "
                  f"--overrides='{{\"spec\":{{\"nodeName\":\"{c.node}\"}}}}' -- nslookup kubernetes.default.svc.cluster.local 10.43.0.10")


def build_parser():
    ap = L.Parser(description=__doc__.split("\n")[0], formatter_class=L.argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    L.add_common_args(ap, ["4.2", "4.3", "4.4", "4.5"])
    ap.add_argument("--role", required=True, choices=["agent", "server"])
    ap.add_argument("--timeout", type=float, default=300, help="seconds to wait for Ready")
    ap.add_argument("--interval", type=float, default=5)
    return ap


def main(argv=None, today=None) -> int:
    a = build_parser().parse_args(argv)
    ctx = Ctx(a, today=today)
    bad = L.validate_ssh_target(ctx)
    if bad:
        print(f"REFUSED: {bad}", file=sys.stderr)
        return 1
    if not a.old_kubeconfig:
        ctx.notes.append("old cluster not checked (no --old-kubeconfig): the old.* checks are SKIP, so the exit status cannot be 0")
    return L.finish(R, ctx, f"Goldentooth postflight: step {a.step}, {a.node} as {a.role}, today {ctx.today}",
                    {"node": a.node, "step": a.step, "role": a.role, "today": str(ctx.today)})


if __name__ == "__main__":
    raise SystemExit(main())
