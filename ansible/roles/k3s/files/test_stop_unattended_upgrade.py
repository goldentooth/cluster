"""Tests for stop-unattended-upgrade.sh with fake processes and fake systemctl/dpkg/fuser.

Run: uv run --with pytest pytest ansible/roles/k3s/files/test_stop_unattended_upgrade.py
Nothing here touches real units, packages or processes: the script's pattern and commands are injected.
"""
import os
import re
import signal
import stat
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

SCRIPT = Path(__file__).with_name("stop-unattended-upgrade.sh")

# A fake unattended-upgrade: SIGTERM only sets a flag; it finishes the current "dpkg run" and exits.
# With IGNORE=1 it ignores SIGTERM entirely. LOCKFILE holds its pid while it "holds the dpkg lock".
FAKE_UU = r"""
import os, signal, sys, time
stop = False
ignore = os.environ.get("IGNORE") == "1"
def h(sig, frm):
    global stop
    if not ignore:
        stop = True
signal.signal(signal.SIGTERM, h)
open(sys.argv[1], "w").write(str(os.getpid()))   # lock "held"
open(sys.argv[2], "w").write("ready")
run = float(os.environ.get("RUN", "1.0"))
for i in range(1000):
    time.sleep(run)                               # one dpkg run
    if stop:
        break
os.unlink(sys.argv[1])                            # lock released
open(sys.argv[3], "a").write("exited-cleanly\n")
"""

FAKE_SYSTEMCTL = """#!/bin/sh
echo "$*" >> "$FAKE_DIR/systemctl.log"
case "$1" in
  is-active) f="$FAKE_DIR/state-$2"; if [ -f "$f" ]; then cat "$f"; else echo inactive; exit 3; fi ;;
  stop) rm -f "$FAKE_DIR/state-$2" ;;
esac
"""

FAKE_FUSER = """#!/bin/sh
# held while the pid in the lock file lives (an unreaped zombie holds nothing)
[ -f "$FAKE_DIR/lock" ] || exit 1
st=$(sed -n 's/^State:[[:space:]]*\\(.\\).*/\\1/p' "/proc/$(cat "$FAKE_DIR/lock")/status" 2>/dev/null)
[ -n "$st" ] && [ "$st" != Z ]
"""

FAKE_DPKG = """#!/bin/sh
echo "$*" >> "$FAKE_DIR/dpkg.log"
case "$1" in
  --audit) [ -f "$FAKE_DIR/audit-bad" ] && echo "The following packages are only half configured: libc6"; exit 0 ;;
  *--configure*|--configure) rm -f "$FAKE_DIR/audit-bad" ;;
esac
"""


def _exe(path: Path, text: str) -> Path:
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


class Env:
    def __init__(self, tmp: Path):
        self.dir = tmp
        self.token = "FAKEUU-" + uuid.uuid4().hex
        self.procs = []
        (tmp / "fake_uu.py").write_text(FAKE_UU)
        _exe(tmp / "systemctl", FAKE_SYSTEMCTL)
        _exe(tmp / "fuser", FAKE_FUSER)
        _exe(tmp / "dpkg", FAKE_DPKG)
        self.env = {
            **os.environ,
            "FAKE_DIR": str(tmp),
            "GT_UU_PATTERN": f"^{self.token}( |$)",
            "GT_UU_WAIT": "20",
            "GT_UU_POLL": "1",
            "GT_SYSTEMCTL": str(tmp / "systemctl"),
            "GT_FUSER": str(tmp / "fuser"),
            "GT_DPKG": str(tmp / "dpkg"),
            "GT_LOCK": str(tmp / "lock"),
        }

    def spawn(self, argv0: str | None = None, **extra) -> subprocess.Popen:
        """Start a process whose /proc cmdline starts with argv0 (default: the injected token)."""
        ready = self.dir / f"ready-{len(self.procs)}"
        argv = [argv0 or self.token, str(self.dir / "fake_uu.py"), str(self.dir / "lock"), str(ready),
                str(self.dir / "exits.log")]
        env = {**self.env, **extra}
        # decoys must not hold the lock file, so give them their own
        if argv0:
            argv[2] = str(self.dir / f"decoy-lock-{len(self.procs)}")
        p = subprocess.Popen(["bash", "-c", 'exec -a "$0" "$@"', argv[0], sys.executable, *argv[1:]], env=env)
        self.procs.append(p)
        for _ in range(100):
            if ready.exists():
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("fake process did not start")
        return p

    def run(self, **extra) -> subprocess.CompletedProcess:
        return subprocess.run(["sh", str(SCRIPT)], env={**self.env, **extra}, capture_output=True, text=True,
                              timeout=60)

    def calls(self, name: str) -> list[str]:
        f = self.dir / name
        return f.read_text().splitlines() if f.exists() else []

    def cleanup(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
            p.wait()


@pytest.fixture
def fx(tmp_path):
    e = Env(tmp_path)
    yield e
    e.cleanup()


def test_cmdline_of_fake_matches_injected_pattern(fx):
    p = fx.spawn()
    cmdline = Path(f"/proc/{p.pid}/cmdline").read_bytes().split(b"\0")[0].decode()
    assert re.match(fx.env["GT_UU_PATTERN"], cmdline.replace("\0", " "))


def test_default_pattern_matches_real_cmdlines_not_shutdown_helper():
    """pgrep -f joins argv with spaces. Real cmdlines seen on harlton:"""
    pat = re.compile(r"^/usr/bin/python3 /usr/bin/unattended-upgrade( |$)")
    assert pat.search("/usr/bin/python3 /usr/bin/unattended-upgrade")
    assert pat.search("/usr/bin/python3 /usr/bin/unattended-upgrade --download-only")
    assert not pat.search("/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal")
    assert not pat.search("sh stop-unattended-upgrade.sh /usr/bin/python3 /usr/bin/unattended-upgrade")
    # and the script's own default really is that pattern
    assert "^/usr/bin/python3 /usr/bin/unattended-upgrade( |$)" in SCRIPT.read_text()


def test_graceful_stop_waits_for_dpkg_run(fx):
    p = fx.spawn(RUN="1.5")
    (fx.dir / "state-apt-daily-upgrade.service").write_text("activating\n")
    t0 = time.time()
    r = fx.run()
    dt = time.time() - t0
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == ["stopped"]
    assert p.poll() is not None                       # gone
    assert fx.calls("exits.log") == ["exited-cleanly"]  # finished its run, not killed
    assert p.returncode == 0
    assert not (fx.dir / "lock").exists()
    assert 0.1 < dt < 10
    assert "stop apt-daily-upgrade.service" in fx.calls("systemctl.log")
    # timers untouched, apt-daily (inactive) not stopped
    log = " ".join(fx.calls("systemctl.log"))
    assert "timer" not in log and "disable" not in log and "mask" not in log
    assert "stop apt-daily.service" not in fx.calls("systemctl.log")


def test_nothing_running_is_idempotent(fx):
    r = fx.run()
    assert r.returncode == 0
    assert r.stdout.strip() == "nothing to stop"
    assert not any(c.startswith("stop") for c in fx.calls("systemctl.log"))
    assert fx.calls("dpkg.log") == ["--audit"]


def test_second_run_after_stop_reports_nothing(fx):
    fx.spawn(RUN="0.3")
    assert fx.run().stdout.split() == ["stopped"]
    assert fx.run().stdout.strip() == "nothing to stop"


def test_shutdown_helper_decoy_survives(fx):
    decoy = fx.spawn(argv0="/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal",
                     RUN="0.5")
    real = fx.spawn(RUN="0.5")
    r = fx.run()
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == ["stopped"]
    assert real.poll() is not None
    assert decoy.poll() is None                       # still alive, never signalled


def test_decoy_alone_means_nothing_to_stop(fx):
    decoy = fx.spawn(argv0="/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal")
    r = fx.run()
    assert r.stdout.strip() == "nothing to stop"
    assert decoy.poll() is None


def test_ignoring_sigterm_fails_without_kill(fx):
    p = fx.spawn(IGNORE="1", RUN="0.5")
    r = fx.run(GT_UU_WAIT="2")
    assert r.returncode == 1
    assert r.stdout.strip() == ""                     # no success marker
    assert "not killing it" in r.stderr
    assert p.poll() is None                           # still alive: no SIGKILL mid-dpkg


def test_kill_flag_sigkills_then_repairs(fx):
    p = fx.spawn(IGNORE="1", RUN="0.5")
    (fx.dir / "audit-bad").write_text("")
    r = fx.run(GT_UU_WAIT="1", GT_UU_KILL="1")
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == ["stopped", "repaired"]
    assert p.wait(5) == -signal.SIGKILL
    assert "--audit" in fx.calls("dpkg.log")
    assert any("--configure -a" in c for c in fx.calls("dpkg.log"))


def test_dpkg_repair_only_when_audit_reports(fx):
    # clean audit, something stopped: no configure
    fx.spawn(RUN="0.3")
    fx.run()
    assert not any("--configure" in c for c in fx.calls("dpkg.log"))
    # audit reports a problem, nothing running: repaired only
    (fx.dir / "audit-bad").write_text("")
    r = fx.run()
    assert r.returncode == 0
    assert r.stdout.strip() == "repaired"
    assert any("--configure -a" in c for c in fx.calls("dpkg.log"))
    # fixed now
    assert fx.run().stdout.strip() == "nothing to stop"


def test_stops_active_units_even_without_process(fx):
    (fx.dir / "state-apt-daily.service").write_text("active\n")
    (fx.dir / "state-apt-daily-upgrade.service").write_text("deactivating\n")
    r = fx.run()
    assert r.stdout.strip() == "stopped"
    assert "stop apt-daily.service" in fx.calls("systemctl.log")
    assert "stop apt-daily-upgrade.service" in fx.calls("systemctl.log")


def test_lock_held_by_other_after_stop_fails(fx):
    # a non-matching process holds the lock; unit was active so we wait, then fail with a clear message
    holder = subprocess.Popen(["sleep", "30"])
    try:
        (fx.dir / "lock").write_text(str(holder.pid))
        (fx.dir / "state-apt-daily.service").write_text("active\n")
        r = fx.run(GT_UU_WAIT="1")
        assert r.returncode == 1
        assert "dpkg lock" in r.stderr
    finally:
        holder.kill()
        holder.wait()


def test_lock_held_by_other_and_nothing_stopped_skips_repair(fx):
    holder = subprocess.Popen(["sleep", "30"])
    try:
        (fx.dir / "lock").write_text(str(holder.pid))
        (fx.dir / "audit-bad").write_text("")
        r = fx.run()
        assert r.returncode == 0, r.stderr
        assert r.stdout.strip() == "nothing to stop"
        assert "skipping" in r.stderr
        assert fx.calls("dpkg.log") == []             # neither --audit nor --configure ran
    finally:
        holder.kill()
        holder.wait()


def _stop_task():
    yaml = pytest.importorskip("yaml")
    tasks = yaml.safe_load((Path(__file__).parent.parent / "tasks" / "main.yml").read_text())
    return next(t for t in tasks if t.get("name") == "Stop a running unattended-upgrade")


@pytest.mark.parametrize("lines,expected", [
    (["stopped"], True),
    (["repaired"], True),
    (["stopped", "repaired"], True),
    (["nothing to stop"], False),
])
def test_role_changed_when_expression(lines, expected):
    jinja2 = pytest.importorskip("jinja2")
    expr = _stop_task()["changed_when"]
    env = jinja2.Environment()
    got = env.compile_expression(expr)(k3s_uu={"stdout": "\n".join(lines) + "\n", "stdout_lines": lines})
    assert bool(got) is expected


def test_role_passes_wait_from_variable():
    task = _stop_task()
    assert task["environment"]["GT_UU_WAIT"] == "{{ k3s_uu_stop_wait }}"
    assert task["register"] == "k3s_uu"


@pytest.mark.parametrize("stdout,expected", [
    ("Reading package lists...\nCalculating upgrade...\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n", False),
    ("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.", False),
    ("Calculating upgrade...\n12 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n", True),
    ("Calculating upgrade...\n10 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n", True),
])
def test_prejoin_upgrade_changed_when_reads_apts_summary(stdout, expected):
    jinja2 = pytest.importorskip("jinja2")
    yaml = pytest.importorskip("yaml")
    tasks = yaml.safe_load((Path(__file__).parent.parent / "tasks" / "main.yml").read_text())
    expr = next(t for t in tasks if t.get("name") == "One apt-get upgrade before the join")["changed_when"]
    assert bool(jinja2.Environment().compile_expression(expr)(k3s_upgrade={"stdout": stdout})) is expected
