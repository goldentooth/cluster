"""Shared helpers for the Goldentooth step 4.3-4.5 preflight and postflight scripts. Stdlib only, Python 3.11+.

Everything here is READ-ONLY by construction:
  - kubectl is only ever called with `get` (or `config current-context`); anything else raises.
  - ssh runs only the constant commands in SSH_CMDS (no value from the command line is ever put in a remote command),
    always with `-o BatchMode=yes -o ConnectTimeout=8`.
  - changes.py is only called with `list`.
  - every command is an argv list (no shell), and node names must match NODE_RE before they are used anywhere.

A check is a function registered with @check(...); it returns Out(status, actual). Statuses:
  PASS, FAIL (exit 1), SKIP (not checked, exit 2 if nothing failed), MANUAL (an attendant command is printed; the
  script does not run it; the final line says how many are left).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Callable

NEW_CONTEXT = "goldentooth-k3s"
API_VIP = "10.4.0.6"
NODE_RE = re.compile(r"^[a-z][a-z0-9]{1,23}$")          # allow-list for every node name, before any use
PURGE_DATE = date(2027, 3, 1)
PURGE_VERIFY_FROM = date(2026, 12, 30)                   # a purge can't have been verified before the analysis run ended                            # Weirwood: study data purged by then
WINDOW = (date(2026, 12, 27), date(2026, 12, 29))        # Weirwood's analysis run: leave the cluster alone
SEAWEED_NODES = ("manderly", "norcross", "oakheart", "payne")   # the four SeaweedFS storage nodes (the Pi 5s)
PI4_TALOS_NOW = ("erenford", "karstark", "lipps")
PI4_LATER = ("fenn", "gardener")
CP_LABEL = "node-role.kubernetes.io/control-plane"
ETCD_LABEL = "node-role.kubernetes.io/etcd"
OLD_CPS = ("allyrion", "bettley", "cargyll")
STEP_NODES = {
    "4.2": ("dalt", "harlton", "jast"),
    "4.3": PI4_TALOS_NOW,
    "4.4": SEAWEED_NODES,
    "4.5": SEAWEED_NODES,
}
EXPECT_ROLE = {"manderly": "agent", "norcross": "server", "oakheart": "server", "payne": "server"}   # plan 4.4
EXPECT_OS = {"4.2": "26.04", "4.3": "26.04", "4.4": "25.10", "4.5": "25.10"}   # Pi 5s upgrade only in 4.5

SSH_OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=8"]
SSH_CMDS = {                      # the only remote commands; all read-only, none contains a shell metacharacter
    "reach": "true",
    "hostname": "hostname",
    "osrel": "cat /etc/os-release",
    "watchdog": "systemctl show -p RuntimeWatchdogUSec",
    "ntp": "timedatectl show -p NTPSynchronized",
    "disk": "df -B1 --output=avail /",
    "kubelet": "systemctl is-active kubelet",
    "k3sbin": "/usr/local/bin/k3s --version",
    "mac": "cat /sys/class/net/eth0/address",
    "ip": "ip -4 -o addr show dev eth0",
    "ps": "ps -eo pid=,etimes=,args=",
    "active_k3s": "systemctl is-active k3s",
    "active_k3s-agent": "systemctl is-active k3s-agent",
    "enabled_k3s": "systemctl is-enabled k3s",
    "enabled_k3s-agent": "systemctl is-enabled k3s-agent",
    "uptime": "cat /proc/uptime",
    "boots": "journalctl --list-boots --no-pager",
}
SAFE_REMOTE = re.compile(r"^[A-Za-z0-9 /_.=,%:-]+$")


class Refused(Exception):
    pass


# ---------------------------------------------------------------- argument validation

def node_name(s: str) -> str:
    if not NODE_RE.match(s):
        raise argparse.ArgumentTypeError(f"{s!r} is not a valid node name (lowercase letters and digits only)")
    return s


def iso_date(s: str) -> date:
    try:
        return date.fromisoformat(s)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{s!r} is not a YYYY-MM-DD date")


def resolve_today(today: date | None = None) -> date:
    """main(argv, today=...) injects the date in code; env GT_K3S_TODAY counts only with GT_K3S_TEST_TODAY=1. No CLI flag."""
    if today is not None:
        return today
    if os.environ.get("GT_K3S_TEST_TODAY") == "1" and os.environ.get("GT_K3S_TODAY"):
        return date.fromisoformat(os.environ["GT_K3S_TODAY"])
    return date.today()


def node_list(s: str) -> list[str]:
    return [node_name(n) for n in s.split(",") if n]


def ssh_target(s: str) -> str:
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$", s):
        raise argparse.ArgumentTypeError(f"{s!r} is not a valid ssh host name")
    return s


class Parser(argparse.ArgumentParser):
    """Usage errors exit 1 (not argparse's 2): 2 means 'passed with skips' here, and a bad call must never read as that."""

    def error(self, message):
        print(f"REFUSED: {message}", file=sys.stderr)
        raise SystemExit(1)


def add_common_args(ap: argparse.ArgumentParser, steps: list[str]) -> None:
    ap.add_argument("--node", required=True, type=node_name)
    ap.add_argument("--step", required=True, choices=steps)
    ap.add_argument("--old-kubeconfig", metavar="PATH", help="read-only access to the old (Talos) cluster; without it every old-cluster check is SKIP")
    ap.add_argument("--old-context")
    ap.add_argument("--old-nodes", type=int, metavar="N", help="expected number of nodes in the old cluster now")
    ap.add_argument("--weirwood-purge-verified", type=iso_date, metavar="DATE")
    ap.add_argument("--seaweedfs-down", type=node_list, default=[], metavar="N1,N2", help="SeaweedFS storage nodes currently down")
    ap.add_argument("--ssh-target", type=ssh_target, help="ssh host name or alias (default: the node name)")
    ap.add_argument("--expect-servers", type=int, metavar="N")
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2], help="the cluster repo (inventory, group_vars, roles/k3s)")
    ap.add_argument("--inventory-extra", action="append", default=[], metavar="FILE",
                    help="an overlay inventory merged over ansible/inventory.yml, like a second `ansible -i` (e.g. ansible/inventory-4.3.yml); repeatable")
    ap.add_argument("--json", action="store_true")


# ---------------------------------------------------------------- results and the check registry

PASS, FAIL, SKIP, MANUAL = "PASS", "FAIL", "SKIP", "MANUAL"


@dataclass
class Out:
    status: str
    actual: str = ""


def ok(actual: str = "") -> Out:
    return Out(PASS, actual)


def fail(actual: str) -> Out:
    return Out(FAIL, actual)


def skip(why: str) -> Out:
    return Out(SKIP, why)


def manual(cmd: str) -> Out:
    return Out(MANUAL, cmd)


@dataclass
class Check:
    id: str
    fn: Callable
    expected: str
    stop: str
    when: Callable = lambda ctx: True
    requires: tuple = ()
    fatal: bool = False                  # a FAIL ends the run: nothing after it is executed


@dataclass
class Result:
    id: str
    status: str
    actual: str
    expected: str
    stop: str
    cmds: list[str]


class Registry:
    def __init__(self):
        self.checks: list[Check] = []

    def check(self, id: str, expected: str, stop: str, when=lambda ctx: True, requires=(), fatal=False):
        def deco(fn):
            self.checks.append(Check(id, fn, expected, stop, when, tuple(requires), fatal))
            return fn
        return deco


def run_checks(reg: Registry, ctx: "Ctx") -> tuple[list[Result], list[str]]:
    results: list[Result] = []
    not_applicable: list[str] = []
    status: dict[str, str] = {}
    halted = ""
    for c in reg.checks:
        if not c.when(ctx):
            not_applicable.append(c.id)
            continue
        if halted:
            r = Result(c.id, SKIP, f"not run: gate {halted} failed", c.expected, c.stop, [])
        else:
            blocked = [q for q in c.requires if status.get(q) != PASS]
            if blocked:
                r = Result(c.id, SKIP, f"not run: needs {', '.join(blocked)} to pass first", c.expected, c.stop, [])
            else:
                ctx.cmds = []
                try:
                    o = c.fn(ctx)
                except Refused as e:
                    o = fail(str(e))
                except Exception as e:                       # a broken check must never read as a pass
                    o = fail(f"internal error in check: {type(e).__name__}: {e}")
                r = Result(c.id, o.status, o.actual, c.expected, c.stop, list(dict.fromkeys(ctx.cmds)))
                if c.fatal and o.status == FAIL:
                    halted = c.id
        status[c.id] = r.status
        results.append(r)
    return results, not_applicable


def exit_code(results: list[Result]) -> int:
    if any(r.status == FAIL for r in results):
        return 1
    if any(r.status == SKIP for r in results):
        return 2
    return 0


def verdict(results: list[Result]) -> str:
    n = {s: sum(r.status == s for r in results) for s in (PASS, FAIL, SKIP, MANUAL)}
    tail = f"{n[PASS]} passed, {n[FAIL]} failed, {n[SKIP]} skipped, {n[MANUAL]} for the attendant (printed, not run)"
    code = exit_code(results)
    head = {0: "PASS", 1: "FAIL: STOP", 2: "PASS WITH SKIPS (not a clean pass)"}[code]
    return f"{head}: {tail}"


def render(title: str, results: list[Result], not_applicable: list[str], as_json: bool, meta: dict, notes: list[str] = ()) -> str:
    code = exit_code(results)
    if as_json:
        return json.dumps({"title": title, "meta": meta, "exit": code, "verdict": verdict(results),
                           "not_applicable": not_applicable, "notes": list(notes), "results": [r.__dict__ for r in results]}, indent=2)
    lines = [title]
    for r in results:
        lines.append(f"[{r.status:6}] {r.id}: {r.actual if r.status != MANUAL else 'attendant runs this, not the script'}")
        for c in r.cmds:
            lines.append(f"           cmd: {c}")
        if r.status == MANUAL:
            lines.append(f"           attendant cmd: {r.actual}")
        lines.append(f"           expected: {r.expected}")
        if r.status == FAIL:
            lines.append(f"           STOP: {r.stop}")
    if not_applicable:
        lines.append(f"not applicable to this step/phase: {', '.join(not_applicable)}")
    lines.extend(f"note: {n}" for n in notes)
    lines.append(verdict(results))
    return "\n".join(lines)


# ---------------------------------------------------------------- running commands

def run(argv: list[str], timeout: float = 30, env: dict | None = None) -> tuple[int, str]:
    """argv only, never a shell. Returns (rc, stdout or stderr); a timeout or a missing binary is rc 124 / 127."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, env=env)
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    except OSError as e:
        return 127, f"{type(e).__name__}: {e}"
    return p.returncode, p.stdout if p.stdout.strip() or not p.stderr.strip() else p.stdout + p.stderr


def parse_json(text: str):
    try:
        return json.loads(text)
    except ValueError:
        return None


class Ctx:
    def __init__(self, args, repo: Path | None = None, today: date | None = None):
        self.a = args
        self.repo = Path(args.repo if repo is None else repo)
        self.today = resolve_today(today)
        self.node = args.node
        self.cmds: list[str] = []
        self.memo: dict = {}
        self.notes: list[str] = []
        self.timeout = 30

    # -- kubectl
    def kube(self, cluster: str, *kargs: str, timeout: float | None = None) -> tuple[int, str]:
        if kargs[:1] != ("get",) and tuple(kargs) != ("config", "current-context"):
            raise Refused(f"internal: kubectl {kargs[:1]} is not a read-only verb")
        if cluster == "new":
            pre = [] if kargs[0] == "config" else ["--context", NEW_CONTEXT]
        else:
            pre = ["--kubeconfig", self.a.old_kubeconfig] + (["--context", self.a.old_context] if self.a.old_context else [])
        argv = ["kubectl", *pre, "--request-timeout=20s", *kargs] if kargs[0] == "get" else ["kubectl", *kargs]
        self.cmds.append(shlex.join(argv))
        return run(argv, timeout or self.timeout)

    def kube_json(self, cluster: str, *kargs: str):
        key = (cluster, kargs)
        if key not in self.memo:
            before = len(self.cmds)
            rc, out = self.kube(cluster, *kargs, "-o", "json")
            self.memo[("cmd",) + key] = self.cmds[before]
            self.memo[key] = parse_json(out) if rc == 0 else None
            if self.memo[key] is None:
                self.memo[key] = Failed(f"kubectl {' '.join(kargs)} failed (rc {rc}): {out.strip()[:200]}")
        else:
            self.cmds.append(self.memo[("cmd",) + key] + "   [answer reused]")
        v = self.memo[key]
        if isinstance(v, Failed):
            raise Refused(v.why)
        return v

    # -- ssh
    @property
    def host(self) -> str:
        return self.a.ssh_target or self.node

    def ssh(self, name: str, timeout: float = 25) -> tuple[int, str]:
        remote = SSH_CMDS[name]                      # KeyError for anything not in the allow-list
        assert SAFE_REMOTE.match(remote), remote
        argv = ["ssh", *SSH_OPTS, "--", self.host, remote]
        self.cmds.append(shlex.join(argv))
        return run(argv, timeout)

    def now(self):
        return utcnow()

    # -- repo files
    def read_repo(self, rel: str) -> str:
        p = self.repo / rel
        self.cmds.append(f"read {rel}")
        try:
            return p.read_text()
        except OSError as e:
            raise Refused(f"cannot read {p}: {e}")


class Failed:
    def __init__(self, why: str):
        self.why = why


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def validate_ssh_target(ctx: "Ctx") -> str | None:
    """--ssh-target may only be the node's own name or its inventory ansible_host IP."""
    t = ctx.a.ssh_target
    if t is None or t == ctx.node:
        return None
    try:
        ip = (all_hosts(inventory(ctx)).get(ctx.node) or {}).get("ansible_host")
    except Refused as e:
        return f"--ssh-target {t!r}: cannot read the inventory to check it ({e})"
    return None if ip and t == ip else f"--ssh-target {t!r} is neither {ctx.node!r} nor its inventory ansible_host ({ip or 'not in the inventory'})"


def kubectl_lines_ready(node: dict) -> bool:
    return any(c.get("type") == "Ready" and c.get("status") == "True" for c in node.get("status", {}).get("conditions", []))


def node_ip(node: dict) -> str:
    return next((a["address"] for a in node.get("status", {}).get("addresses", []) if a.get("type") == "InternalIP"), "")


def is_cp(node: dict) -> bool:
    return CP_LABEL in node.get("metadata", {}).get("labels", {})


def poll(fn: Callable[[], bool], timeout: float, interval: float) -> bool:
    end = time.monotonic() + timeout
    while True:
        if fn():
            return True
        if time.monotonic() >= end:
            return False
        time.sleep(interval)


# ---------------------------------------------------------------- gates (pure functions of the arguments)

def node_gate(step: str, node: str, today: date, purge_verified: date | None) -> str | None:
    """None if the node may be worked on in this step now, else the refusal text."""
    if node == "inchfield":
        if today < PURGE_DATE:
            return ("inchfield is never touched before 2027-03-01: the live Weirwood database is on its local disk "
                    "(offices/goldentooth-works.md, Weirwood: hands off until the purge)")
        return "inchfield waits for step 5 (weirwood volumes live on it); it is not a step 4.3 node"
    if node in PI4_LATER:
        return f"{node} waits for step 5 (its volumes hold ntfy, theatre or weirwood data; those apps move by backup and restore)"
    if node not in STEP_NODES[step]:
        who = {"4.2": "dalt, harlton, jast", "4.3": ", ".join(PI4_TALOS_NOW), "4.4": ", ".join(SEAWEED_NODES), "4.5": ", ".join(SEAWEED_NODES)}[step]
        extra = " (the Pi 5s are step 4.4/4.5, never 4.3)" if node in SEAWEED_NODES and step == "4.3" else ""
        return f"{node} is not a step {step} node; allowed: {who}{extra}"
    return None


def purge_gate(step: str, today: date, verified: date | None) -> str | None:
    if step not in ("4.4", "4.5") or today >= PURGE_DATE:
        return None
    if verified is None:
        return ("step 4.4/4.5 is refused before 2027-03-01: it takes SeaweedFS (Weirwood's only backups) down. "
                "Needs --weirwood-purge-verified DATE once the purge is confirmed")
    if verified > today:
        return f"--weirwood-purge-verified {verified} is in the future"
    if verified < PURGE_VERIFY_FROM:
        return f"--weirwood-purge-verified {verified} is before {PURGE_VERIFY_FROM}: the analysis run has not even happened by then"
    return None


def seaweed_gate(step: str, node: str, down: list[str]) -> str | None:
    if step not in ("4.4", "4.5") or node not in SEAWEED_NODES:
        return None
    others = {d for d in down if d in SEAWEED_NODES and d != node}
    if others:
        return (f"two SeaweedFS storage nodes would be down at once ({node} and {', '.join(sorted(others))}): "
                "Weirwood rule, never take two down together")
    return None


def window_gate(today: date) -> tuple[bool, str]:
    """Dec 27-29 2026 is refused outright: there is no override."""
    inside = WINDOW[0] <= today <= WINDOW[1]
    if inside:
        return False, f"{today} is inside Dec 27-29 2026 (Weirwood's analysis run): leave the cluster alone"
    return True, f"today {today} is outside Dec 27-29 2026"


# ---------------------------------------------------------------- repo parsers

def pin_version(defaults_text: str) -> str | None:
    m = re.search(r"^k3s_version:\s*(v[\w.+-]+)\s*$", defaults_text, re.M)
    return m.group(1) if m else None


def parse_macs(all_yml: str) -> dict[str, str]:
    """goldentooth_pi4_macs: lines like  "d8:3a:dd:8a:7d:aa": allyrion  (an ordered table)."""
    return {m.group(1).lower(): m.group(2) for m in re.finditer(r'^\s*"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})":\s*([a-z0-9-]+)\s*$', all_yml, re.M)}


def reservation_ip(all_yml: str, node: str) -> str | None:
    """Best effort: the comment 'dalt .13 ... lipps .21' plus the table order (alphabetical) give each Pi 4's reservation."""
    names = list(parse_macs(all_yml).values())
    m = re.search(r"\b([a-z0-9]+) \.(\d+) \.\.\. ([a-z0-9]+) \.(\d+)", all_yml)
    if not m or node not in names or m.group(1) not in names or m.group(3) not in names:
        return None
    a, b = names.index(m.group(1)), names.index(m.group(3))
    if int(m.group(2)) + (b - a) != int(m.group(4)):
        return None                                  # the table doesn't fit the comment: don't guess
    return f"10.4.0.{int(m.group(2)) + names.index(node) - a}"


def _scalar(v: str):
    v = v.strip()
    return {"true": True, "false": False}.get(v, v.strip("'\""))


def parse_yaml_subset(text: str) -> dict:
    """Block maps, `key: {a: b, c:}` flow maps and scalars: enough for ansible/inventory.yml (no lists, no anchors)."""
    root: dict = {}
    stack: list[tuple[int, dict]] = [(-1, root)]
    for raw in text.splitlines():
        line = re.sub(r"\s+#.*$", "", raw.rstrip())
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        key, _, rest = line.strip().partition(":")
        rest = rest.strip()
        while stack[-1][0] >= indent:
            stack.pop()
        parent = stack[-1][1]
        if rest.startswith("{"):
            d = {}
            for part in rest.strip("{}").split(","):
                if part.strip():
                    k, _, v = part.partition(":")
                    d[k.strip()] = _scalar(v) if v.strip() else None
            parent[key] = d
        elif rest == "":
            parent[key] = {}
            stack.append((indent, parent[key]))
        else:
            parent[key] = _scalar(rest)
    return root


def group_hosts(inv: dict, name: str) -> dict[str, dict]:
    """Hosts of a group, children included, with the group's vars merged under the host's own."""
    def find(node: dict, want: str, inherited: dict):
        for gname, g in (node.get("children") or {}).items():
            if not isinstance(g, dict):
                continue
            gv = {**inherited, **(g.get("vars") or {})}
            if gname == want:
                return g, gv
            r = find(g, want, gv)
            if r:
                return r
        return None

    found = find(inv.get("all", {}), name, inv.get("all", {}).get("vars", {}))
    if not found:
        return {}
    g, gv = found
    out = {h: {**gv, **(v or {})} for h, v in (g.get("hosts") or {}).items()}
    for cname in (g.get("children") or {}):
        out.update(group_hosts(inv, cname))
    return out


def all_hosts(inv: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}

    def walk(node: dict, inherited: dict):
        gv = {**inherited, **(node.get("vars") or {})}
        for h, v in (node.get("hosts") or {}).items():
            out[h] = {**out.get(h, {}), **gv, **(v or {})}
        for g in (node.get("children") or {}).values():
            if isinstance(g, dict):
                walk(g, gv)

    walk(inv.get("all", {}), {})
    return out


# ---------------------------------------------------------------- changes.py list

CHANGE_RE = re.compile(r"^(\S+) \[(open|overdue|grace|over)\] (\S+) (\S*) (\S+)\.\.(\S+) \| ")


def parse_changes(text: str) -> list[dict]:
    """Lines written by changes.describe(): `<id> [state] <system> <nodes,> <at>..<end> | <who>: <what> | why: ... `."""
    out = []
    for line in text.splitlines():
        m = CHANGE_RE.match(line)
        if m:
            out.append({"id": m.group(1), "state": m.group(2), "system": m.group(3),
                        "nodes": [n for n in m.group(4).split(",") if n], "line": line})
    return out


DEFAULT_CHANGES = Path.home() / "Projects/ndouglas/small-council/infra/changes/changes.py"
CHANGES_RECENT_HOURS = 720


def read_changes(changes_py: str | Path | None = None, cmds: list[str] | None = None) -> tuple[list[dict] | None, str]:
    """The one way to read the change log (shared with gt_pi5_copy.py: `gt_k3s_lib.read_changes`).

    changes.py picks /var/lib/council-governor/changes.jsonl only when COUNCIL_HOST=lefford is in ITS environment;
    otherwise it reads a per-user, normally empty log and says 'no changes'. It has no --log option, so the
    environment is set here. Returns (records, problem): records is a list (maybe empty) of parse_changes() dicts
    (state open|overdue|grace|over, system, nodes, id, line), or None with a reason when it could not run.
    An EMPTY list over the last 720 h means the log is probably the wrong one: callers must not treat it as 'nothing open'."""
    path = Path(os.environ.get("GT_CHANGES_PY") or changes_py or DEFAULT_CHANGES)
    argv = [sys.executable, str(path), "list", "--recent", str(CHANGES_RECENT_HOURS)]
    env = {**os.environ, "COUNCIL_HOST": "lefford"}
    if cmds is not None:
        cmds.append("COUNCIL_HOST=lefford " + shlex.join(argv))
    rc, out = run(argv, 30, env=env)
    if rc != 0:
        return None, f"changes.py list failed (rc {rc}): {out.strip()[:150]}"
    recs = parse_changes(out)
    if not recs and "no changes in the last" not in out:
        return None, "changes.py list printed nothing I can parse (format changed?)"
    return recs, ""


EMPTY_LOG_WHY = ("changes.py list shows no record at all in the last 720 h: that is what the wrong (per-user, empty) log looks like, "
                 "and this script cannot tell it from a quiet cluster. Run where /var/lib/council-governor/changes.jsonl is current "
                 "(lefford), or pass --changes-empty-ok to accept an empty log")


def finish(reg: Registry, ctx: Ctx, title: str, meta: dict) -> int:
    results, na = run_checks(reg, ctx)
    print(render(title, results, na, ctx.a.json, meta, ctx.notes))
    return exit_code(results)


# ---------------------------------------------------------------- shared check bodies (each script registers them)

def pin(ctx: Ctx) -> str:
    v = pin_version(ctx.read_repo("ansible/roles/k3s/defaults/main.yml"))
    if not v:
        raise Refused("no k3s_version in ansible/roles/k3s/defaults/main.yml")
    return v


def merge_inventory(base: dict, extra: dict) -> dict:
    """Deep merge, like ansible's several `-i` files: groups and hosts add up, later values win."""
    out = dict(base)
    for k, v in extra.items():
        out[k] = merge_inventory(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def inventory(ctx: Ctx) -> dict:
    inv = parse_yaml_subset(ctx.read_repo("ansible/inventory.yml"))
    for extra in getattr(ctx.a, "inventory_extra", []) or []:
        rel = extra if not Path(extra).is_absolute() else str(Path(extra).relative_to(ctx.repo)) if Path(extra).is_relative_to(ctx.repo) else None
        if rel is None:
            raise Refused(f"--inventory-extra {extra} is outside the repo")
        inv = merge_inventory(inv, parse_yaml_subset(ctx.read_repo(rel)))
    return inv


def new_nodes(ctx: Ctx) -> list[dict]:
    return ctx.kube_json("new", "get", "nodes")["items"]


def c_context(ctx: Ctx) -> Out:
    rc, out = ctx.kube("new", "config", "current-context")
    cur = out.strip()
    if rc != 0:
        return fail(f"kubectl config current-context failed: {cur[:120]}")
    return ok(cur) if cur == NEW_CONTEXT else fail(f"active context is {cur!r}, not {NEW_CONTEXT!r}")


def c_vip(ctx: Ctx) -> Out:
    rc, out = run_readyz(ctx, API_VIP)
    return ok(f"https://{API_VIP}:6443/readyz -> ok") if (rc == 0 and out.strip() == "ok") else fail(f"rc {rc}: {out.strip()[:120]}")


def run_readyz(ctx: Ctx, ip: str) -> tuple[int, str]:
    argv = ["kubectl", "--context", NEW_CONTEXT, "--request-timeout=10s", "--server", f"https://{ip}:6443", "get", "--raw", "/readyz"]
    ctx.cmds.append(shlex.join(argv))
    return run(argv, 20)


def c_nodes_ready(ctx: Ctx) -> Out:
    ns = new_nodes(ctx)
    bad = [n["metadata"]["name"] for n in ns if not kubectl_lines_ready(n)]
    names = ",".join(sorted(n["metadata"]["name"] for n in ns))
    return fail(f"not Ready: {','.join(bad)} (of {names})") if bad or not ns else ok(f"{len(ns)} nodes Ready: {names}")


def c_cp_count(ctx: Ctx, want: int) -> Out:
    ns = new_nodes(ctx)
    cps = sorted(n["metadata"]["name"] for n in ns if is_cp(n))
    etcd = sorted(n["metadata"]["name"] for n in ns if ETCD_LABEL in n["metadata"].get("labels", {}))
    if len(cps) == want and cps == etcd:
        return ok(f"{want} control-plane+etcd nodes: {','.join(cps)}")
    return fail(f"control-plane label on {len(cps)} ({','.join(cps)}), etcd label on {len(etcd)} ({','.join(etcd)}); wanted {want}")


def c_versions(ctx: Ctx) -> Out:
    want = pin(ctx)
    got = {n["metadata"]["name"]: n["status"]["nodeInfo"]["kubeletVersion"] for n in new_nodes(ctx)}
    bad = {k: v for k, v in got.items() if v != want}
    return fail(f"pin {want}; off the pin: {bad}") if bad or not got else ok(f"all {len(got)} nodes at {want}")


def lease_age(spec: dict, now: datetime) -> float | None:
    t = spec.get("renewTime")
    if not t:
        return None
    try:
        dt = datetime.fromisoformat(re.sub(r"(\.\d{6})\d*Z$", r"\1Z", t).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (now - dt).total_seconds()


def c_leases(ctx: Ctx) -> Out:
    held, bad = [], []
    cps = {n["metadata"]["name"] for n in new_nodes(ctx) if is_cp(n)}
    for name in ("plndr-cp-lock", "plndr-svcs-lock"):
        try:
            l = ctx.kube_json("new", "get", "lease", "-n", "kube-system", name)
        except Refused as e:
            bad.append(f"{name}: {e}")
            continue
        spec = l.get("spec") or {}
        holder = spec.get("holderIdentity") or ""
        age = lease_age(spec, ctx.now())
        if holder and age is None:
            bad.append(f"{name}: no usable renewTime")
        elif holder and age > 2 * (spec.get("leaseDurationSeconds") or 15):
            bad.append(f"{name}: held by {holder} but last renewed {age:.0f}s ago (lease {spec.get('leaseDurationSeconds') or 15}s): stale")
        elif not holder:
            bad.append(f"{name}: no holder")
        elif holder not in cps:
            bad.append(f"{name}: holder {holder!r} is not a control-plane node")
        else:
            held.append(f"{name}={holder} (renewed {age:.0f}s ago)")
    return fail("; ".join(bad)) if bad else ok(", ".join(held))


def ssh_ok(ctx: Ctx, name: str) -> tuple[bool, str]:
    rc, out = ctx.ssh(name)
    return rc == 0, out.strip()


def c_watchdog(ctx: Ctx) -> Out:
    good, out = ssh_ok(ctx, "watchdog")
    m = re.search(r"RuntimeWatchdogUSec=(\S+)", out)
    if not good or not m:
        return fail(f"could not read it: {out[:120]}")
    v = m.group(1)
    return fail(f"RuntimeWatchdogUSec={v} (disabled)") if v in ("0", "infinity", "") else ok(f"RuntimeWatchdogUSec={v}")


def package_holders(ps_out: str) -> tuple[list[str], list[str]]:
    """(unattended-upgrade runs, other apt/dpkg lock holders). The always-on `unattended-upgrade-shutdown` helper
    is not a run and holds no lock."""
    uu, other = [], []
    for line in ps_out.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        pid, age, args = parts
        argv0 = args.split()
        if re.match(r"/usr/bin/python3 /usr/bin/unattended-upgrade( |$)", args.strip()):     # the stop script's pattern: --download-only, -v too
            uu.append(f"pid {pid} (running {age}s)")
        elif "unattended-upgrade-shutdown" in args:
            continue
        elif "apt.systemd.daily" in args or (argv0 and Path(argv0[0]).name in ("apt", "apt-get", "aptitude", "dpkg")):
            other.append(f"pid {pid}: {args[:80]}")
    return uu, other


def c_clock(ctx: Ctx) -> Out:
    good, out = ssh_ok(ctx, "ntp")
    return ok("NTPSynchronized=yes") if good and out == "NTPSynchronized=yes" else fail(out[:120] or "no answer")


def c_hostname(ctx: Ctx) -> Out:
    good, out = ssh_ok(ctx, "hostname")
    return ok(out) if good and out == ctx.node else fail(f"hostname is {out!r}, expected {ctx.node!r}")


def c_ip_matches_inventory(ctx: Ctx) -> Out:
    hosts = all_hosts(inventory(ctx))
    want = (hosts.get(ctx.node) or {}).get("ansible_host")
    if not want:
        return fail(f"{ctx.node} has no ansible_host in ansible/inventory.yml")
    good, out = ssh_ok(ctx, "ip")
    if not good:
        return fail(f"ssh: {out[:120]}")
    return ok(f"{want} on eth0") if re.search(rf"\binet {re.escape(want)}/", out) else fail(f"inventory says {want}; eth0 has: {out[:160]}")
