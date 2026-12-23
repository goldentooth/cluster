#!/usr/bin/env python3
"""gt_pi5_copy: pull the Pi 5 data dirs to lefford before the step 4.4 crossover.

Stdlib only; runs on lefford (as root, or with --allow-nonroot for tests).
For each of manderly, norcross, oakheart, payne it plans and (only with --go)
runs an rsync pull of /var/lib/longhorn and /opt/local-path-provisioner into
<dest>/<node>/var/lib/longhorn and <dest>/<node>/opt/local-path-provisioner,
then verifies by sha256 manifests on both sides.

Default is a dry run: it reads (ssh find/du, a free-space check) and prints the
exact commands; it writes nothing. See plans/goldentooth-step4-prep/datacopy-44.md.

WEIRWOOD LIMITS (binding, hard-coded below, tested):
  * SeaweedFS volume dirs hold Weirwood snapshots and must not be copied off the
    cluster before the purge (by Mar 1 2027). Their top-level names are listed
    (readdir of the root) but their contents are never read, sized, hashed or
    copied unless --weirwood-purge-verified YYYY-MM-DD is given with a date that
    is <= today and >= 2026-12-30 (the operator affirms the snapshots are
    deleted and vacuumed).
  * Before 2027-03-01 --go, --verify-only and --restore-plan are refused unless
    that flag is valid (Loki/Prometheus PVCs may hold Weirwood-derived content;
    the plan holds all of 4.4 until the purge). The dry run stays allowed.
  * Nothing runs on 2026-12-27..29 (the analysis run), in any mode, and there is
    NO override for that window. Before 2026-12-24 only
    --override-date-window "reason" (non-blank) gets past.
  * Names containing "weirwood" (any case) are excluded inside units too.
  * --change must be an OPEN change record (infra/changes/changes.py list)
    that names the node.
  * Only manderly, norcross, oakheart, payne. Never inchfield (weirwood's DB).
  * Anything named *weirwood* is never copied, with or without any flag.
  * Whitelist, fail closed: a top-level entry this tool does not recognise
    stops the run until the operator names it with --allow-path.

Exit codes: 0 ok; 2 a gate refused (nothing touched); 3 not enough free space;
4 verification differs on a --quiesced run; 5 unclassified entries; 6 rsync or
ssh failed (re-run the same command: it is restartable); 7 not quiesced;
8 nothing to copy (no allowed units on the node). With several nodes the exit
code is the worst by severity (4, 7, 3, 6, 5, 8, 0), and a result line is printed
for every node.
"""
import argparse
import datetime
import fnmatch
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

# ----------------------------------------------------------------------------
# Config constants (the include/exclude policy). Edit here, not in the logic.
# ----------------------------------------------------------------------------
ALLOWED_NODES = ("manderly", "norcross", "oakheart", "payne")
NEVER_NODES = ("inchfield",)

WINDOW_NOT_BEFORE = datetime.date(2026, 12, 24)
FREEZE_FIRST = datetime.date(2026, 12, 27)   # Weirwood analysis run
FREEZE_LAST = datetime.date(2026, 12, 29)
HOLD_UNTIL = datetime.date(2027, 3, 1)       # Weirwood purge deadline
PURGE_NOT_BEFORE = datetime.date(2026, 12, 30)

SPACE_FACTOR = 1.3
CHANGE_RE = re.compile(r"^chg-\d{8}-\d{4}-[0-9a-f]{4}$")
SSH_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")

# source root -> directories directly under it whose children are the units
# (the local-path provisioner's PVC dirs on the NVMe live one level down).
ROOTS = {
    "/var/lib/longhorn": {"expand": ["local-path-provisioner"]},
    "/opt/local-path-provisioner": {"expand": []},
}

# Never copied, never overridable. Matched (case-insensitive) on every unit path.
ALWAYS_DENY = ["*weirwood*"]

# SeaweedFS paths. fnmatch on the unit's path relative to the root (top-level
# entry, or local-path-provisioner/<pvc dir>). Applied to UNITS only, never to
# file names inside a unit (Minecraft's level.dat must not match "*.dat").
# Taken from the old gitops repo: master/volume/filer hostPath under
# /var/lib/longhorn (infrastructure/seaweedfs/server-release.yaml), the filer
# leveldb at /var/lib/longhorn/filer_store (meta-backup-cronjob.yaml). The exact
# directory names the chart creates under that prefix could not be seen (no node
# access), hence the wide patterns; an over-match only skips, never copies.
SEAWEEDFS_PATTERNS = [
    "object_store", "object_store/*", "filer_store", "filer_store/*",
    "*seaweed*", "master", "master*", "filer", "filer*", "volume", "volume*",
    "data[0-9]*", "vol_dir*", "*.dat", "*.idx", "*.vif", "*.ecx", "*.ecj",
    "*.ec[0-9][0-9]", "*.cpd", "*.cpx", "*.note",
    # SeaweedFS CSI / alertmanager PVCs provisioned by the seaweedfs class
    "*/pvc-*_seaweedfs_*", "pvc-*_seaweedfs_*",
    "*/pvc-*_weirwood_*", "pvc-*_weirwood_*",
]

# Recognised non-SeaweedFS units (everything else is "unclassified").
# local-path PVC dirs are named pvc-<uid>_<namespace>_<claim>.
KNOWN_UNIT_PATTERNS = ["pvc-*", "local-path-provisioner/pvc-*"]

# lost+found, and the Ansible roles' own dirs under /var/lib/longhorn: sd_flasher_dir
# (sd-flash), netboot_root (gt-netboot), k3s_data_dir (k3s). Not data to copy; they
# must not stop the run (exit 5), and are never copied (the whitelist ends in exclude-all).
IGNORED_NAMES = ["lost+found", "sd-flash", "gt-netboot", "k3s"]

# processes of the old cluster whose presence means the node is not quiet
# (fnmatch on `ps -e -o comm=`; container workloads are invisible to the fd scan)
OLD_CLUSTER_PROCS = ["kubelet", "containerd*", "crio", "kube-proxy"]
RECENT_MINUTES = 2

# any path component containing this, in any case, is excluded inside units too
WEIRWOOD_RSYNC = "--exclude=*[Ww][Ee][Ii][Rr][Ww][Oo][Oo][Dd]*"
WEIRWOOD_FIND = "! -ipath '*weirwood*'"
DEFAULT_CHANGES_PY = "~/Projects/ndouglas/small-council/infra/changes/changes.py"
CHANGES_RECENT_HOURS = 168
CHANGES_LINE_RE = re.compile(r"^(\S+) \[(open|overdue|grace|over)\] (\S+) (\S*) (\S+)\.\.(\S+) \| ")

DEFAULT_CIPHER = "chacha20-poly1305@openssh.com"  # fastest measured on a Pi 4 (no AES instructions)
RSYNC_BASE = ["-aHAX", "-x", "--numeric-ids", "--partial", "--inplace", "--human-readable"]
HASH_JOBS = 4


class Refuse(Exception):
    def __init__(self, msg, code=2):
        super().__init__(msg)
        self.code = code


# ----------------------------------------------------------------------------
# Logging
# ----------------------------------------------------------------------------
_lock = threading.Lock()


class Log:
    def __init__(self):
        self.files = []
        self.prefix = ""

    def line(self, msg=""):
        text = "".join(self.prefix + l + "\n" for l in str(msg).split("\n"))
        with _lock:
            sys.stdout.write(text)
            sys.stdout.flush()
            for f in self.files:
                f.write(text)
                f.flush()

    def raw(self, s):
        with _lock:
            sys.stdout.write(s)
            sys.stdout.flush()
            for f in self.files:
                f.write(s)
                f.flush()


# ----------------------------------------------------------------------------
# Pure policy functions (unit tested)
# ----------------------------------------------------------------------------
def _match(name, patterns):
    n = name.lower()
    return any(fnmatch.fnmatchcase(n, p.lower()) for p in patterns)


def classify(rel, purge_ok=False, allow_paths=(), excludes=()):
    """Return one of: allow, ignore, deny-weirwood, deny-seaweedfs, excluded,
    unclassified. rel is the unit path relative to its root."""
    if rel in IGNORED_NAMES:
        return "ignore"
    if _match(rel, ALWAYS_DENY):
        return "deny-weirwood"
    if _match(rel, SEAWEEDFS_PATTERNS):
        return "allow" if purge_ok else "deny-seaweedfs"
    if excludes and any(fnmatch.fnmatchcase(rel, p) for p in excludes):
        return "excluded"
    if _match(rel, KNOWN_UNIT_PATTERNS):
        return "allow"
    if rel in allow_paths:
        return "allow"
    return "unclassified"


def check_nodes(nodes):
    if not nodes:
        raise Refuse("--nodes is required")
    for n in nodes:
        if n in NEVER_NODES:
            raise Refuse(f"{n} is never touched (Weirwood's database lives there)")
        if n not in ALLOWED_NODES:
            raise Refuse(f"{n!r} is not one of {', '.join(ALLOWED_NODES)}")
    if len(set(nodes)) != len(nodes):
        raise Refuse("duplicate node names")


def check_date_window(today, override_reason):
    """The analysis run (Dec 27-29) has NO override. Before Dec 24 only a
    non-blank --override-date-window reason gets past."""
    if FREEZE_FIRST <= today <= FREEZE_LAST:
        raise Refuse(f"{today} is inside the Weirwood analysis run ({FREEZE_FIRST}..{FREEZE_LAST}): "
                     "nothing is touched, in any mode, and there is no override")
    if today < WINDOW_NOT_BEFORE:
        if override_reason and override_reason.strip():
            return (f"DATE WINDOW OVERRIDDEN ({today} is before {WINDOW_NOT_BEFORE}); "
                    f"reason: {override_reason.strip()}")
        raise Refuse(f"{today} is before {WINDOW_NOT_BEFORE}; --override-date-window REASON "
                     "(non-blank) is the only way past this")
    if override_reason:
        return f"date window not needed today; override reason recorded: {override_reason.strip()}"
    return None


def check_purge(today, value):
    """Return True when SeaweedFS paths may be handled."""
    if not value:
        return False
    try:
        d = datetime.date.fromisoformat(value)
    except ValueError:
        raise Refuse(f"--weirwood-purge-verified wants YYYY-MM-DD, got {value!r}")
    if d > today:
        raise Refuse(f"--weirwood-purge-verified {d} is in the future")
    if d < PURGE_NOT_BEFORE:
        raise Refuse(f"--weirwood-purge-verified {d} is before {PURGE_NOT_BEFORE}: "
                     "the snapshots cannot have been purged yet")
    return True


def check_hold(today, purge_ok, moving):
    """Before the purge deadline, anything that moves data needs a valid
    --weirwood-purge-verified. The dry run is exempt."""
    if moving and today < HOLD_UNTIL and not purge_ok:
        raise Refuse(f"--go, --verify-only and --restore-plan are held until {HOLD_UNTIL} (Weirwood purge) "
                     "unless --weirwood-purge-verified YYYY-MM-DD is valid; the dry run is allowed")


def check_change_open(changes_py, change, nodes):
    """changes.py reads the real log (/var/lib/council-governor/changes.jsonl) only
    with COUNCIL_HOST=lefford in its environment, and sudo drops the environment,
    so it is set here. The record must be a goldentooth* system, state exactly
    'open', and name every node."""
    path = os.path.expanduser(changes_py or os.environ.get("GT_CHANGES_PY") or DEFAULT_CHANGES_PY)
    if not os.path.isfile(path):
        raise Refuse(f"cannot verify the change record: {path} not found (--changes-py)")
    env = dict(os.environ, COUNCIL_HOST="lefford")
    p = subprocess.run([sys.executable, path, "list", "--recent", str(CHANGES_RECENT_HOURS)],
                       capture_output=True, text=True, env=env)
    if p.returncode != 0:
        raise Refuse(f"changes.py list failed ({p.returncode}): {p.stderr.strip()[-300:]}")
    recs = [m for m in (CHANGES_LINE_RE.match(l) for l in p.stdout.splitlines()) if m]
    if not recs:
        raise Refuse("changes.py list shows no change records at all in the last "
                     f"{CHANGES_RECENT_HOURS} h. Either none was opened, or it is reading the wrong log: it uses "
                     "/var/lib/council-governor/changes.jsonl only with COUNCIL_HOST=lefford (set by this tool), "
                     "so check the file exists and is readable by this user")
    for m in recs:
        if m.group(1) == change:
            if not m.group(3).startswith("goldentooth"):
                raise Refuse(f"change {change} is for system {m.group(3)!r}, not goldentooth*")
            if m.group(2) != "open":
                raise Refuse(f"change {change} is [{m.group(2)}], not open")
            named = [n for n in m.group(4).split(",") if n]
            missing = [n for n in nodes if n not in named]
            if missing:
                raise Refuse(f"change {change} does not name node(s) {', '.join(missing)} (it names: {m.group(4) or 'none'})")
            return
    raise Refuse(f"change {change} is not among the change records of the last {CHANGES_RECENT_HOURS} h")


def check_change(change):
    if not change or not CHANGE_RE.match(change):
        raise Refuse("--change chg-YYYYMMDD-HHMM-xxxx (an open change record) is required")


def check_dest(dest):
    if not dest or not os.path.isabs(dest):
        raise Refuse("--dest must be an absolute path")
    if not os.path.isdir(dest):
        raise Refuse(f"--dest {dest} is not an existing directory (it is not created for you)")
    real = os.path.realpath(dest)
    if real == "/":
        raise Refuse("--dest / refused")
    for root in ROOTS:
        r = os.path.realpath(root)
        if real == r or real.startswith(r + os.sep):
            raise Refuse(f"--dest {dest} is inside a source root {root}")
    return real


def dest_for(real_dest, node, root):
    """Target dir for a node's root. Raises if it would leave dest."""
    target = os.path.normpath(os.path.join(real_dest, node, root.lstrip("/")))
    if not target.startswith(real_dest + os.sep):
        raise Refuse(f"computed target {target} is outside dest")
    if not os.path.realpath(target).startswith(real_dest + os.sep):
        raise Refuse(f"target {target} resolves (symlink) outside dest")
    return target


def free_bytes(path):
    return shutil.disk_usage(path).free


def check_space(free, total_remaining):
    need = int(total_remaining * SPACE_FACTOR)
    if free < need:
        raise Refuse(f"free space {free} < {SPACE_FACTOR} x {total_remaining} = {need} bytes", code=3)
    return need


# ----------------------------------------------------------------------------
# Command construction
# ----------------------------------------------------------------------------
def ssh_opts(cfg):
    """Options shared by every ssh (and by rsync's -e)."""
    o = ["-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=accept-new"]
    if getattr(cfg, "ssh_known_hosts", None):
        o += ["-o", "UserKnownHostsFile=" + cfg.ssh_known_hosts]
    if getattr(cfg, "ssh_identity", None):
        o += ["-i", cfg.ssh_identity]
    return o


def host_of(cfg, node):
    u = getattr(cfg, "ssh_user", None)
    return f"{u}@{node}" if u else node


def ssh_cmd(node, cfg, remote):
    return ["ssh"] + ssh_opts(cfg) + ["-c", cfg.cipher, host_of(cfg, node), remote]


def sudo_sh(script):
    return "sudo -n sh -c " + shlex.quote(script)


def glob_esc(path):
    """Escape rsync/find glob characters in a literal path."""
    return re.sub(r"([\\\[\]*?])", r"\\\1", path)


def filter_args(allowed_rels, denied_rels, files=()):
    """Rsync filter rules: denied first, then a whitelist, then exclude all.
    The final '- *' means nothing unlisted is ever copied, even if it appears
    after the plan was made. First match wins in rsync."""
    args = [WEIRWOOD_RSYNC]
    for rel in denied_rels:
        args.append("--exclude=/" + glob_esc(rel))
    dirs = []
    for rel in allowed_rels:
        parts = rel.split("/")
        for i in range(1, len(parts)):
            d = "/".join(parts[:i])
            if d not in dirs:
                dirs.append(d)
    for d in dirs:
        args.append("--include=/" + glob_esc(d) + "/")
    for rel in allowed_rels:
        # a directory unit takes its whole subtree; a file or symlink unit is itself
        args.append("--include=/" + glob_esc(rel) + ("" if rel in files else "/***"))
    args.append("--exclude=*")
    return args


def rsync_pull_cmd(node, root, target, allowed, denied, cipher, bwlimit, delete, extra=(), opts=(), files=()):
    ssh = shlex.join(["ssh", "-c", cipher] + list(opts) + ["-o", "Compression=no"])
    cmd = ["rsync"] + RSYNC_BASE + ["--info=progress2,stats2", "-e", ssh,
                                    "--rsync-path=sudo -n rsync"]
    if bwlimit:
        cmd.append(f"--bwlimit={bwlimit}")
    if delete:
        cmd.append("--delete")
    cmd += list(extra)
    cmd += filter_args(allowed, denied, files)
    cmd += [f"{node}:{root}/", target + "/"]
    return cmd


def rsync_push_cmd(node, root, source, allowed, denied, cipher, dry, opts=(), files=()):
    ssh = shlex.join(["ssh", "-c", cipher] + list(opts) + ["-o", "Compression=no"])
    cmd = ["rsync"] + RSYNC_BASE + ["--info=progress2,stats2", "-e", ssh,
                                    "--rsync-path=sudo -n rsync"]
    if dry:
        cmd += ["-n", "-i"]
    cmd += filter_args(allowed, denied, files)
    cmd += [source + "/", f"{node}:{root}/"]
    return cmd


def manifest_script(root, rels, strict=True):
    """Shell script (run in the root) that prints manifest lines:
    'F<TAB>size<TAB>path', 'L<TAB>target<TAB>path', 'H<TAB>sha256<TAB>path'.
    Stops at once if the cd fails. strict: a failing sha256sum fails the script
    (a live source may lose files between find and hash, so it is tolerated there).
    Names containing 'weirwood' are dropped from every find."""
    units = " ".join(shlex.quote("./" + r) for r in rels)
    keep = WEIRWOOD_FIND
    fail = "exit 1" if strict else "true"
    return (f"cd {shlex.quote(root)} || exit 1; "
            f"find {units} {keep} \\( \\( -type f -printf 'F\\t%s\\t%p\\n' \\) -o \\( -type l -printf 'L\\t%l\\t%p\\n' \\) \\) ; "
            f"h=$(find {units} {keep} -type f -print0 | xargs -0 -r -P {HASH_JOBS} -n 32 sha256sum) || {fail}; "
            f"printf '%s\\n' \"$h\" | sed -e 's/^\\\\//' -e 's/^\\([0-9a-f]*\\)  /H\\t\\1\\t/'")


def parse_manifest(text):
    files, links, hashes = {}, {}, {}
    for ln in text.splitlines():
        parts = ln.split("\t", 2)
        if len(parts) != 3:
            continue
        kind, a, path = parts
        if kind == "F":
            files[path] = int(a)
        elif kind == "L":
            links[path] = a
        elif kind == "H":
            hashes[path] = a
    return {"files": files, "links": links, "hashes": hashes}


def unit_of(path, rels):
    p = path[2:] if path.startswith("./") else path
    for r in rels:
        if p == r or p.startswith(r + "/"):
            return r
    return "?"


def per_unit(man, rels):
    out = {r: [0, 0] for r in rels}
    for p, sz in man["files"].items():
        u = unit_of(p, rels)
        out.setdefault(u, [0, 0])
        out[u][0] += 1
        out[u][1] += sz
    return out


def diff_manifests(src, dst):
    only_src = sorted(set(src["hashes"]) - set(dst["hashes"]))
    only_dst = sorted(set(dst["hashes"]) - set(src["hashes"]))
    changed = sorted(p for p in set(src["hashes"]) & set(dst["hashes"])
                     if src["hashes"][p] != dst["hashes"][p])
    link_diff = sorted(p for p in set(src["links"]) | set(dst["links"])
                       if src["links"].get(p) != dst["links"].get(p))
    return {"missing_in_dest": only_src, "extra_in_dest": only_dst,
            "hash_differs": changed, "symlink_differs": link_diff}


# ----------------------------------------------------------------------------
# Execution helpers
# ----------------------------------------------------------------------------
def run_capture(cmd, log, check=True):
    log.line("$ " + shlex.join(cmd))
    p = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if check and p.returncode != 0:
        raise Refuse(f"command failed ({p.returncode}): {shlex.join(cmd)[:300]}\n{p.stderr.strip()[-600:]}", code=6)
    return p


def run_stream(cmd, log):
    log.line("$ " + shlex.join(cmd))
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    while True:
        chunk = p.stdout.read1(4096) if hasattr(p.stdout, "read1") else p.stdout.read(4096)
        if not chunk:
            break
        log.raw(chunk.decode(errors="replace"))
    return p.wait()


def enumerate_units(node, root, cfg, log):
    """Names only (readdir of the root and of the expand dirs). Never looks
    inside a SeaweedFS directory."""
    def listdir(path):
        script = f"find {shlex.quote(path)} -mindepth 1 -maxdepth 1 -printf '%y %f\\n'"
        p = run_capture(ssh_cmd(node, cfg, sudo_sh(script)), log)
        out = []
        for ln in p.stdout.splitlines():
            if len(ln) > 2 and ln[1] == " ":
                out.append((ln[2:], ln[0]))
        return sorted(out)
    units = []
    expand = ROOTS[root]["expand"]
    for name, kind in listdir(root):
        if name in expand and kind == "d":
            # the container dir itself is not a unit; its children are
            deny = classify(name, cfg.purge_ok, cfg.allow_paths, cfg.excludes)
            if deny in ("deny-weirwood", "deny-seaweedfs"):
                units.append((name, kind))
                continue
            for child, ckind in listdir(root + "/" + name):
                units.append((name + "/" + child, ckind))
        else:
            units.append((name, kind))
    return units


def free_and_have(real_dest, node_target):
    have = 0
    if os.path.isdir(node_target):
        for dp, _dn, fn in os.walk(node_target):
            for f in fn:
                try:
                    have += os.lstat(os.path.join(dp, f)).st_size
                except OSError:
                    pass
    return have


# ----------------------------------------------------------------------------
# Per-node work
# ----------------------------------------------------------------------------
class Cfg:
    pass


def plan_node(node, cfg, log):
    plan = {"node": node, "roots": {}, "total": 0}
    for root in ROOTS:
        units = enumerate_units(node, root, cfg, log)
        allowed, denied, unclassified, ignored, files = [], [], [], [], []
        for rel, _kind in units:
            c = classify(rel, cfg.purge_ok, cfg.allow_paths, cfg.excludes)
            log.line(f"  {root}/{rel}: {c}")
            if c == "allow":
                allowed.append(rel)
                if _kind != "d":
                    files.append(rel)
            elif c in ("deny-weirwood", "deny-seaweedfs", "excluded"):
                denied.append(rel)
            elif c == "ignore":
                ignored.append(rel)
            else:
                unclassified.append(rel)
        sizes = {}
        if allowed:
            script = f"cd {shlex.quote(root)} && du -sb --exclude='*[Ww][Ee][Ii][Rr][Ww][Oo][Oo][Dd]*' -- " + " ".join(shlex.quote("./" + r) for r in allowed)
            p = run_capture(ssh_cmd(node, cfg, sudo_sh(script)), log)
            for ln in p.stdout.splitlines():
                sz, _, path = ln.partition("\t")
                if sz.isdigit():
                    sizes[path[2:] if path.startswith("./") else path] = int(sz)
        plan["roots"][root] = {"allowed": allowed, "denied": denied, "unclassified": unclassified,
                               "ignored": ignored, "sizes": sizes, "files": files}
        plan["total"] += sum(sizes.values())
    return plan


SEVERITY = (4, 7, 3, 6, 5, 8)      # worst first; 0 last


def worst(codes):
    codes = [c for c in codes if c]
    if not codes:
        return 0
    return min(codes, key=lambda c: SEVERITY.index(c) if c in SEVERITY else len(SEVERITY))


def safe_node(node, cfg, today, log):
    """One node's failure must not discard the others' results."""
    try:
        return do_node(node, cfg, today, log)
    except Refuse as e:
        log.line(f"{node}: REFUSED: {e}")
        return e.code
    except Exception as e:      # a bug or an OS error is still a result for this node
        log.line(f"{node}: ERROR {type(e).__name__}: {e}")
        return 6


def do_node(node, cfg, today, log):
    log.line(f"== {node}: plan ({'GO' if cfg.go else 'dry run'}) ==")
    plan = plan_node(node, cfg, log)
    unclassified = [f"{r}/{u}" for r, d in plan["roots"].items() for u in d["unclassified"]]
    if unclassified:
        log.line("UNCLASSIFIED (nothing is copied until each is named with --allow-path REL after looking at it):")
        for u in unclassified:
            log.line("  " + u)
        return 5
    for root, d in plan["roots"].items():
        log.line(f"-- {node}:{root}: {len(d['allowed'])} units, {sum(d['sizes'].values())} bytes (du -sb)")
        for u in d["allowed"]:
            log.line(f"   copy {u} {d['sizes'].get(u, '?')}")
        for u in d["denied"]:
            log.line(f"   SKIP {u}")
    if not any(d["allowed"] for d in plan["roots"].values()):
        log.line(f"{node}: NOTHING TO COPY: no allowed units on the node (everything is held back or ignored). "
                 "Not verified, nothing done.")
        return 8
    node_dir = os.path.join(cfg.real_dest, node)
    have = free_and_have(cfg.real_dest, node_dir)
    remaining = max(0, plan["total"] - have)
    free = free_bytes(cfg.real_dest)
    log.line(f"{node}: source {plan['total']} bytes, already in dest {have}, free {free}, "
             f"needs >= {SPACE_FACTOR} x {remaining}")
    check_space(free, remaining)
    cmds = []
    for root, d in plan["roots"].items():
        if not d["allowed"]:
            continue
        target = dest_for(cfg.real_dest, node, root)
        cmds.append((root, target, d, rsync_pull_cmd(host_of(cfg, node), root, target, d["allowed"], d["denied"],
                                                     cfg.cipher, cfg.bwlimit, cfg.delete,
                                                     opts=ssh_opts(cfg), files=d["files"])))
    for _r, _t, _d, c in cmds:
        log.line("PLAN: " + shlex.join(c))
    if not cfg.go:
        log.line(f"{node}: dry run, nothing written. Verification would run: sha256 manifests of the units above "
                 "on the node and in dest, diff, per-unit file and byte counts.")
        return 0
    return go_node(node, cfg, plan, cmds, log)


def go_node(node, cfg, plan, cmds, log):
    meta = os.path.join(cfg.real_dest, node, "_gt_copy")
    os.makedirs(meta, exist_ok=True)
    f = open(os.path.join(meta, f"{cfg.change}.log"), "a")
    log.files.append(f)
    try:
        log.line(f"change {cfg.change}; node {node}; quiesced={cfg.quiesced}; delete={cfg.delete}")
        if cfg.quiesced:
            why = not_quiet(node, cfg, plan, log)
            if why:
                for w in why:
                    log.line("NOT QUIESCED: " + w)
                log.line("Scale the workloads to 0, stop the old kubelet/containerd, wait, then re-run.")
                return 7
        rc_final = 0
        if not cfg.verify_only:
            for root, target, d, cmd in cmds:
                os.makedirs(target, exist_ok=True)
                rc = run_stream(cmd, log)
                log.line(f"rsync {root} exit {rc}")
                if rc == 24 and not cfg.quiesced:
                    log.line("(24 = files vanished while copying: expected on a live pass)")
                elif rc != 0:
                    log.line("rsync failed. Re-run the same command: it resumes (--partial --inplace).")
                    return 6
        if cfg.verify == "none":
            log.line("verification skipped by --verify none: this copy is NOT verified")
            return rc_final
        return verify_node(node, cfg, plan, meta, log)
    finally:
        log.files.remove(f)
        f.close()


def not_quiet(node, cfg, plan, log):
    """Reasons the node cannot be treated as quiesced (empty = quiet):
    old-cluster processes running, a file under an allowed unit written in the
    last RECENT_MINUTES, or a process with a unit file open (extra)."""
    why = []
    p = run_capture(ssh_cmd(node, cfg, "ps -e -o comm="), log)
    names = sorted({l.strip() for l in p.stdout.splitlines() if l.strip()})
    bad = [n for n in names if any(fnmatch.fnmatchcase(n, pat) for pat in OLD_CLUSTER_PROCS)]
    if bad:
        why.append("old-cluster processes are running on the node: " + ", ".join(bad))
    for root, d in plan["roots"].items():
        if not d["allowed"]:
            continue
        units = " ".join(shlex.quote("./" + r) for r in d["allowed"])
        script = f"cd {shlex.quote(root)} || exit 1; find {units} -xdev -mmin -{RECENT_MINUTES} -print -quit"
        q = run_capture(ssh_cmd(node, cfg, sudo_sh(script)), log)
        if q.stdout.strip():
            why.append(f"{root}: something was modified in the last {RECENT_MINUTES} min (e.g. {q.stdout.strip().splitlines()[0]})")
    busy = open_users(node, cfg, plan, log)
    if busy:
        why.append("processes still have files open under the units to copy: " + ", ".join(busy))
    return why


def open_users(node, cfg, plan, log):
    """Processes holding files open under the ALLOWED units only (never the
    whole roots: the k3s data dir and SeaweedFS dirs are not scanned or named)."""
    paths = [f"{root}/{u}" for root, d in plan["roots"].items() for u in d["allowed"]]
    if not paths:
        return []
    lnames = " -o ".join(f"-lname {shlex.quote(glob_esc(x))} -o -lname {shlex.quote(glob_esc(x) + '/*')}" for x in paths)
    fixed = " ".join("-e " + shlex.quote(" " + x + "/") for x in paths)
    script = (f"find /proc/[0-9]*/fd -maxdepth 1 \\( {lnames} \\) 2>/dev/null | cut -d/ -f3; "
              f"grep -l -F {fixed} /proc/[0-9]*/maps 2>/dev/null | cut -d/ -f3; true")
    p = run_capture(ssh_cmd(node, cfg, sudo_sh(script)), log)
    own = {str(os.getpid())}
    return sorted(set(p.stdout.split()) - own)


def verify_node(node, cfg, plan, meta, log):
    summary = {"node": node, "change": cfg.change, "quiesced": cfg.quiesced, "roots": {}}
    total_diff = 0
    for root, d in plan["roots"].items():
        rels = d["allowed"]
        if not rels:
            continue
        log.line(f"-- verify {node}:{root} (sha256 both sides, {HASH_JOBS} parallel hashers each)")
        target = dest_for(cfg.real_dest, node, root)
        script = manifest_script(root, rels, strict=cfg.quiesced)
        local_script = manifest_script(target, rels)
        res = {}

        errs = []

        def guarded(key, fn):
            try:
                res[key] = fn()
            except Refuse as e:
                errs.append(e)

        ts = [threading.Thread(target=guarded, args=("src", lambda: run_capture(
                  ssh_cmd(node, cfg, sudo_sh(script)), log).stdout)),
              threading.Thread(target=guarded, args=("dst", lambda: run_capture(
                  ["sh", "-c", local_script], log).stdout))]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        if errs or "src" not in res or "dst" not in res:
            raise errs[0] if errs else Refuse("manifest step failed", code=6)
        base = os.path.join(meta, f"{cfg.change}-{root.strip('/').replace('/', '_')}")
        with open(base + ".src.manifest", "w") as fh:
            fh.write(res["src"])
        with open(base + ".dest.manifest", "w") as fh:
            fh.write(res["dst"])
        src, dst = parse_manifest(res["src"]), parse_manifest(res["dst"])
        diff = diff_manifests(src, dst)
        ndiff = sum(len(v) for v in diff.values())
        total_diff += ndiff
        with open(base + ".diff", "w") as fh:
            for k, v in diff.items():
                for p in v:
                    fh.write(f"{k}\t{p}\n")
        us, ud = per_unit(src, rels), per_unit(dst, rels)
        log.line(f"{'unit':60s} {'src files':>10s} {'dst files':>10s} {'src bytes':>16s} {'dst bytes':>16s}")
        for r in rels:
            mark = "" if us[r] == ud.get(r) else "  <-- DIFFERS"
            log.line(f"{r[:60]:60s} {us[r][0]:>10d} {ud.get(r, [0, 0])[0]:>10d} "
                     f"{us[r][1]:>16d} {ud.get(r, [0, 0])[1]:>16d}{mark}")
        log.line(f"{root}: {len(src['hashes'])} files hashed on source, {len(dst['hashes'])} in dest, "
                 f"{ndiff} differences (missing {len(diff['missing_in_dest'])}, extra {len(diff['extra_in_dest'])}, "
                 f"hash {len(diff['hash_differs'])}, symlink {len(diff['symlink_differs'])})")
        summary["roots"][root] = {"units": {r: {"src": us[r], "dst": ud.get(r, [0, 0])} for r in rels},
                                  "diff_counts": {k: len(v) for k, v in diff.items()},
                                  "manifest_src": base + ".src.manifest",
                                  "manifest_dest": base + ".dest.manifest", "diff": base + ".diff"}
    summary["verified"] = bool(cfg.quiesced and total_diff == 0 and summary["roots"])
    with open(os.path.join(meta, f"{cfg.change}.summary.json"), "w") as fh:
        json.dump(summary, fh, indent=1)
    if total_diff == 0 and cfg.quiesced:
        log.line(f"{node}: VERIFIED: sources were quiesced and every file's sha256 matches.")
        return 0
    if total_diff == 0:
        log.line(f"{node}: no differences, but the source was LIVE: not a verified copy; the window pass decides.")
        return 0
    if cfg.quiesced:
        log.line(f"{node}: VERIFICATION FAILED on a quiesced source: {total_diff} differences (see .diff files). STOP.")
        return 4
    log.line(f"{node}: {total_diff} differences on a LIVE source (expected for open files); not a verified copy.")
    return 0


# ----------------------------------------------------------------------------
# Restore plan (prints only)
# ----------------------------------------------------------------------------
def restore_plan(cfg, log):
    log.line("RESTORE PLAN (the undo). Prints only; nothing is run.")
    log.line("Before any restore: the workloads that use the paths are scaled to 0, kubelet/k3s on the node is stopped.")
    log.line("No --delete is used; restoring over a changed node leaves newer extra files in place: decide that first.")
    for node in cfg.nodes:
        for root in ROOTS:
            src = dest_for(cfg.real_dest, node, root)
            if not os.path.isdir(src):
                log.line(f"# {node}: nothing under {src}")
                continue
            allowed, denied, files = [], [], []
            for name in sorted(os.listdir(src)):
                if name in ROOTS[root]["expand"] and os.path.isdir(os.path.join(src, name)):
                    kids = [name + "/" + k for k in sorted(os.listdir(os.path.join(src, name)))]
                else:
                    kids = [name]
                for rel in kids:
                    c = classify(rel, cfg.purge_ok, cfg.allow_paths, cfg.excludes)
                    (allowed if c == "allow" else denied).append(rel)
                    full = os.path.join(src, rel)
                    if c == "allow" and (os.path.islink(full) or not os.path.isdir(full)):
                        files.append(rel)
            log.line(f"# {node} {root}: restore {len(allowed)} units; held back {len(denied)}")
            log.line("  1. dry run: " + shlex.join(rsync_push_cmd(host_of(cfg, node), root, src, allowed, denied, cfg.cipher, True, ssh_opts(cfg), files)))
            log.line("  2. real:    " + shlex.join(rsync_push_cmd(host_of(cfg, node), root, src, allowed, denied, cfg.cipher, False, ssh_opts(cfg), files)))
    log.line("After: re-run this tool with --verify-only to compare node and copy, then start the workloads.")
    log.line("Ownership: rsync -aHAX --numeric-ids on both ends; the copy keeps uid/gid only if lefford ran it as root.")
    return 0


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--nodes", nargs="+", metavar="NODE", help="of: " + ", ".join(ALLOWED_NODES))
    p.add_argument("--dest", help="absolute path of an existing directory on lefford")
    p.add_argument("--change", help="open change record id, chg-YYYYMMDD-HHMM-xxxx")
    p.add_argument("--go", action="store_true", help="actually copy (default: dry run)")
    p.add_argument("--restore-plan", action="store_true", help="print the rsync-back commands only")
    p.add_argument("--verify-only", action="store_true", help="with --go: skip rsync, only manifests and diff")
    p.add_argument("--verify", choices=["manifest", "none"], default="manifest")
    p.add_argument("--quiesced", action="store_true",
                   help="affirm the workloads are scaled to 0; the node is checked for open files; a diff is then fatal")
    p.add_argument("--delete", action="store_true",
                   help="rsync --delete inside the destination (window pass: removes blocks the source compacted away)")
    p.add_argument("--bwlimit", type=int, metavar="KBPS", help="rsync --bwlimit")
    p.add_argument("--cipher", default=DEFAULT_CIPHER, help="ssh cipher (default %(default)s)")
    p.add_argument("--jobs", type=int, default=1, help="nodes in parallel (console lines interleave; each node also has its own log under dest)")
    p.add_argument("--exclude", action="append", default=[], metavar="PATTERN",
                   help="fnmatch on a unit path (top-level entry or local-path-provisioner/<pvc dir>); repeatable")
    p.add_argument("--allow-path", action="append", default=[], metavar="REL",
                   help="admit an unclassified unit by exact relative path (cannot override SeaweedFS or Weirwood rules)")
    p.add_argument("--weirwood-purge-verified", metavar="YYYY-MM-DD",
                   help="I checked the Weirwood snapshots are deleted and vacuumed (date >= 2026-12-30, <= today)")
    p.add_argument("--override-date-window", metavar="REASON",
                   help="only for dates BEFORE 2026-12-24 (non-blank reason); there is no override for 2026-12-27..29")
    p.add_argument("--ssh-user", metavar="USER", help="ssh login on the Pi 5s (root on lefford has no ssh aliases)")
    p.add_argument("--ssh-identity", metavar="PATH", help="private key file (used with IdentitiesOnly=yes)")
    p.add_argument("--ssh-known-hosts", metavar="PATH",
                   help="dedicated UserKnownHostsFile (StrictHostKeyChecking=accept-new); required except for --restore-plan")
    p.add_argument("--changes-py", metavar="PATH",
                   help="infra/changes/changes.py (default: $GT_CHANGES_PY, else " + DEFAULT_CHANGES_PY + ")")
    p.add_argument("--allow-nonroot", action="store_true", help="tests only: ownership is not preserved")
    return p


def main(argv=None, today=None):
    a = build_parser().parse_args(argv)
    today = today or datetime.date.today()
    log = Log()
    cfg = Cfg()
    try:
        check_change(a.change)
        log.line(f"gt_pi5_copy change={a.change} date={today} mode="
                 f"{'restore-plan' if a.restore_plan else 'GO' if a.go else 'dry-run'}")
        note = check_date_window(today, a.override_date_window)
        if note:
            log.line(note)
        check_nodes(a.nodes)
        check_change_open(a.changes_py, a.change, a.nodes)
        purge_ok = check_purge(today, a.weirwood_purge_verified)
        check_hold(today, purge_ok, a.go or a.restore_plan or a.verify_only)
        log.line("SeaweedFS paths: " + (f"INCLUDED (purge verified by operator on {a.weirwood_purge_verified})"
                                        if purge_ok else "EXCLUDED (Weirwood hold: top-level names are listed, contents never read, sized, hashed or copied)"))
        log.line("Weirwood paths (*weirwood*) are always excluded.")
        cfg.real_dest = check_dest(a.dest)
        if not a.restore_plan and os.geteuid() != 0 and not a.allow_nonroot:
            raise Refuse("run as root (ownership must be preserved); --allow-nonroot is for tests")
        if a.verify_only and not a.go:
            raise Refuse("--verify-only needs --go")
        if a.ssh_user is not None and not SSH_USER_RE.fullmatch(a.ssh_user):   # match() lets "root\n" through
            # it becomes USER@node, ssh's own argument: "-oProxyCommand=..." would be read as an option
            raise Refuse(f"--ssh-user {a.ssh_user!r} is not a plain user name")
        if not a.restore_plan:
            if not a.ssh_known_hosts:
                raise Refuse("--ssh-known-hosts PATH (a dedicated known_hosts file) is required")
            if a.ssh_identity and not os.path.isfile(a.ssh_identity):
                raise Refuse(f"--ssh-identity {a.ssh_identity} is not a file")
        if a.jobs < 1:
            raise Refuse("--jobs must be >= 1")
        if not shutil.which("ssh") or not shutil.which("rsync"):
            raise Refuse("ssh and rsync must be on PATH")
        cfg.__dict__.update(nodes=a.nodes, go=a.go, change=a.change, cipher=a.cipher, bwlimit=a.bwlimit,
                            delete=a.delete, quiesced=a.quiesced, verify=a.verify, verify_only=a.verify_only,
                            excludes=a.exclude, allow_paths=a.allow_path, purge_ok=purge_ok, ssh_user=a.ssh_user, ssh_identity=a.ssh_identity,
                            ssh_known_hosts=a.ssh_known_hosts)
        if a.restore_plan:
            return restore_plan(cfg, log)
        rcs = {}
        if a.jobs == 1 or len(a.nodes) == 1:
            for n in a.nodes:
                rcs[n] = safe_node(n, cfg, today, log)
        else:
            def one(n):
                l = Log()
                l.prefix = f"[{n}] "
                return safe_node(n, cfg, today, l)
            with ThreadPoolExecutor(max_workers=a.jobs) as ex:
                for n, rc in zip(a.nodes, ex.map(one, a.nodes)):
                    rcs[n] = rc
        for n, rc in rcs.items():
            log.line(f"result: {n}={rc}")
        w = worst(rcs.values())
        log.line(f"result: worst={w} (severity order 4, 7, 3, 6, 5, 8, 0)")
        return w
    except Refuse as e:
        log.line(f"REFUSED: {e}")
        return e.code


if __name__ == "__main__":
    sys.exit(main())
