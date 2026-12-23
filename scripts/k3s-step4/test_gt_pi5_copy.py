"""Tests for gt_pi5_copy. Run: uv run --with pytest pytest test_gt_pi5_copy.py

A fake `ssh` (runs the remote command locally), a `sudo` shim and an `rsync`
shim (records, then runs the real local rsync) live in a temp PATH dir. The
"nodes" are temp trees; nothing here touches a real host.
"""
import datetime
import json
import os
import shutil
import stat
import subprocess
import sys
import textwrap

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gt_pi5_copy as gt  # noqa: E402

D = datetime.date
OK_DAY = D(2026, 12, 26)
LATE_DAY = D(2027, 1, 5)
CHG = "chg-20261226-0900-abcd"
REAL_RSYNC = shutil.which("rsync")


@pytest.fixture
def env(tmp_path, monkeypatch):
    shim = tmp_path / "shim"
    shim.mkdir()
    log = tmp_path / "shim.log"
    log.write_text("")
    (shim / "ssh").write_text(textwrap.dedent(f"""\
        #!/bin/bash
        echo "ssh $*" >> {log}
        while [ $# -gt 0 ]; do
          case "$1" in -o|-c|-l|-i|-p) shift 2;; -*) shift;; *) break;; esac
        done
        shift   # the host name
        exec sh -c "$*"
        """))
    (shim / "sudo").write_text('#!/bin/bash\nif [ "$1" = -n ]; then shift; fi\nexec "$@"\n')
    (shim / "rsync").write_text(textwrap.dedent(f"""\
        #!/bin/bash
        echo "rsync $*" >> {log}
        if [ -n "$FAKE_RSYNC_RC" ]; then exit "$FAKE_RSYNC_RC"; fi
        exec {REAL_RSYNC} "$@"
        """))
    for n in ("ssh", "sudo", "rsync"):
        p = shim / n
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{shim}:{os.environ['PATH']}")

    # the "node": two source roots as temp dirs
    node = tmp_path / "node"
    lh = node / "var/lib/longhorn"
    opt = node / "opt/local-path-provisioner"
    monkeypatch.setattr(gt, "ROOTS", {str(lh): {"expand": ["local-path-provisioner"]}, str(opt): {"expand": []}})

    def w(path, data=b"x"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    w(lh / "object_store/1.dat", b"SEAWEED-VOLUME-WITH-WEIRWOOD-SNAPSHOTS" * 100)
    w(lh / "filer_store/000001.ldb", b"filer-meta" * 50)
    w(lh / "local-path-provisioner/pvc-aaa_monitoring_prometheus/chunks/0001", os.urandom(200_000))
    w(lh / "local-path-provisioner/pvc-aaa_monitoring_prometheus/wal/00000001", os.urandom(50_000))
    w(lh / "local-path-provisioner/pvc-bbb_downdelving_world/level.dat", os.urandom(30_000))
    w(lh / "local-path-provisioner/pvc-ccc_seaweedfs_alertmanager/silences", b"s")
    w(lh / "local-path-provisioner/pvc-eee_weirwood_snap/db", b"participant data")
    w(opt / "pvc-ddd_pds_pds-data/db.sqlite", os.urandom(40_000))
    os.symlink("db.sqlite", opt / "pvc-ddd_pds_pds-data/link")
    dest = tmp_path / "dest"
    dest.mkdir()
    monkeypatch.setattr(gt, "free_bytes", lambda p: 10**12)

    class E:
        pass
    e = E()
    e.tmp, e.log, e.lh, e.opt, e.dest, e.w = tmp_path, log, lh, opt, dest, w

    def run(*args, today=OK_DAY, nodes=("manderly",), change=CHG, dest_arg=None, nonroot=True, capsys=None):
        argv = []
        if nodes is not None:
            argv += ["--nodes", *nodes]
        if change is not None:
            argv += ["--change", change]
        argv += ["--dest", str(dest) if dest_arg is None else dest_arg]
        if nonroot:
            argv += ["--allow-nonroot"]
        argv += list(args)
        rc = gt.main(argv, today=today)
        return rc
    e.run = run
    e.shimlog = lambda: log.read_text()
    e.copied = lambda node="manderly": dest / node
    return e


def tree(path):
    out = []
    for dp, dn, fn in os.walk(path):
        for f in fn:
            out.append(os.path.relpath(os.path.join(dp, f), path))
    return sorted(out)


# ------------------------------------------------------------------ gate (b): dates
@pytest.mark.parametrize("day,ok", [
    (D(2026, 12, 23), False), (D(2026, 12, 24), True), (D(2026, 12, 26), True),
    (D(2026, 12, 27), False), (D(2026, 12, 28), False), (D(2026, 12, 29), False),
    (D(2026, 12, 30), True), (D(2027, 3, 1), True)])
def test_date_window_unit(day, ok):
    if ok:
        assert gt.check_date_window(day, None) is None
    else:
        with pytest.raises(gt.Refuse):
            gt.check_date_window(day, None)


def test_date_override_needs_reason():
    assert "OVERRIDDEN" in gt.check_date_window(D(2026, 12, 28), "emergency, change X")
    for r in ("", "   ", None):
        with pytest.raises(gt.Refuse):
            gt.check_date_window(D(2026, 12, 28), r)


@pytest.mark.parametrize("day", [D(2026, 12, 23), D(2026, 12, 27), D(2026, 12, 28), D(2026, 12, 29)])
@pytest.mark.parametrize("extra", [[], ["--go"], ["--restore-plan"]])
def test_window_refuses_everything_before_any_ssh(env, day, extra, capsys):
    assert env.run(*extra, today=day) == 2
    assert "REFUSED" in capsys.readouterr().out
    assert env.shimlog() == ""            # not one ssh or rsync call
    assert tree(env.dest) == []


def test_window_override_goes_ahead_and_is_logged(env, capsys):
    assert env.run("--override-date-window", "change X needs it", today=D(2026, 12, 28)) == 0
    out = capsys.readouterr().out
    assert "DATE WINDOW OVERRIDDEN" in out and "change X needs it" in out


# ------------------------------------------------------------------ gate (c): nodes, change
@pytest.mark.parametrize("nodes", [["inchfield"], ["manderly", "inchfield"], ["fenn"], ["dalt"], ["manderly", "manderly"]])
def test_node_gate(env, nodes, capsys):
    assert env.run(nodes=nodes) == 2
    assert env.shimlog() == ""


def test_node_gate_missing(env):
    assert env.run(nodes=None) == 2
    assert env.shimlog() == ""


def test_all_four_nodes_allowed(env):
    gt.check_nodes(["manderly", "norcross", "oakheart", "payne"])


@pytest.mark.parametrize("chg", [None, "", "chg-1", "chg-20261226-0900-ABCD", "x-20261226-0900-abcd", "chg-20261226-0900-abcd; rm"])
def test_change_gate(env, chg, capsys):
    assert env.run(change=chg) == 2
    assert env.shimlog() == ""


def test_change_id_is_printed_in_every_mode(env, capsys):
    env.run()
    assert CHG in capsys.readouterr().out
    env.run("--restore-plan")
    assert CHG in capsys.readouterr().out


def test_go_log_file_names_change(env):
    assert env.run("--go", "--verify", "none") == 0
    logs = list((env.dest / "manderly/_gt_copy").glob("*.log"))
    assert logs and CHG in logs[0].read_text()


# ------------------------------------------------------------------ gate (d): dest
def test_dest_gates(env, tmp_path):
    f = tmp_path / "afile"
    f.write_text("x")
    for bad in ("relative/dir", str(tmp_path / "nope"), str(f), "/", str(env.lh), str(env.lh / "local-path-provisioner")):
        assert env.run(dest_arg=bad) == 2, bad
    assert env.shimlog() == ""


def test_dest_for_never_leaves_dest(env, tmp_path):
    real = str(env.dest.resolve())
    assert gt.dest_for(real, "manderly", "/var/lib/longhorn").startswith(real + "/manderly/")
    os.makedirs(env.dest / "payne")
    os.symlink(str(tmp_path), env.dest / "payne" / "var")  # escape attempt
    with pytest.raises(gt.Refuse):
        gt.dest_for(real, "payne", "/var/lib/longhorn")
    with pytest.raises(gt.Refuse):
        gt.dest_for(real, "../..", "/x")


def test_go_writes_only_inside_dest(env):
    before = sorted(os.listdir(env.tmp))
    assert env.run("--go") == 0
    assert sorted(os.listdir(env.tmp)) == before            # nothing new beside dest, node, shim
    assert os.path.isdir(env.dest / "manderly")


def test_nonroot_refused_without_flag(env, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert env.run(nonroot=False) == 2


# ------------------------------------------------------------------ gate (a): SeaweedFS / Weirwood
def test_classify_rules():
    c = gt.classify
    assert c("object_store") == "deny-seaweedfs"
    assert c("filer_store") == "deny-seaweedfs"
    assert c("seaweedfs-master-data") == "deny-seaweedfs"
    assert c("12.dat") == "deny-seaweedfs"                     # a volume file at the top of the dir
    assert c("local-path-provisioner/pvc-1_seaweedfs_x") == "deny-seaweedfs"
    assert c("local-path-provisioner/pvc-1_monitoring_prometheus") == "allow"
    assert c("local-path-provisioner/pvc-2_downdelving_world") == "allow"   # its level.dat is inside, not a unit
    assert c("pvc-3_pds_pds-data") == "allow"
    assert c("something-new") == "unclassified"
    assert c("something-new", allow_paths=["something-new"]) == "allow"
    assert c("lost+found") == "ignore"
    assert c("k3s") == "ignore"
    assert c("pvc-4_gym_gym", excludes=["pvc-4_*"]) == "excluded"


def test_weirwood_and_seaweed_cannot_be_allow_listed():
    assert gt.classify("object_store", allow_paths=["object_store"]) == "deny-seaweedfs"
    assert gt.classify("pvc-9_weirwood_data", True, ["pvc-9_weirwood_data"]) == "deny-weirwood"
    assert gt.classify("pvc-9_WeirWood_data", True) == "deny-weirwood"


@pytest.mark.parametrize("val,today,ok", [
    (None, LATE_DAY, False), ("2026-12-30", LATE_DAY, True), ("2027-01-05", LATE_DAY, True),
    ("2026-12-29", LATE_DAY, None), ("2026-12-01", LATE_DAY, None), ("2027-01-06", LATE_DAY, None),
    ("30-12-2026", LATE_DAY, None), ("2026-12-30", D(2026, 12, 30), True)])
def test_purge_flag_unit(val, today, ok):
    if ok is None:
        with pytest.raises(gt.Refuse):
            gt.check_purge(today, val)
    else:
        assert gt.check_purge(today, val) is ok


def test_without_purge_flag_seaweed_is_never_touched(env, capsys):
    assert env.run("--go", today=LATE_DAY) == 0
    out = capsys.readouterr().out
    log = env.shimlog()
    got = tree(env.copied())
    assert not any("object_store" in p or "filer_store" in p or "weirwood" in p or "seaweedfs" in p for p in got)
    assert any("pvc-aaa_monitoring_prometheus/chunks/0001" in p for p in got)
    assert any("pvc-bbb_downdelving_world/level.dat" in p for p in got)   # level.dat is not a SeaweedFS file
    assert any("pds-data/db.sqlite" in p for p in got)
    # never listed inside, sized or hashed: the only mentions are exclusion rules and the skip lines
    for line in log.splitlines():
        if "object_store" in line or "filer_store" in line:
            assert "--exclude=/object_store" in line or "--exclude=/filer_store" in line
            assert "--include=/object_store" not in line and "--include=/filer_store" not in line
    for line in log.splitlines():
        for needle in ("du -sb", "sha256sum"):
            if needle in line:
                assert "object_store" not in line and "filer_store" not in line and "seaweedfs" not in line
    assert "EXCLUDED (Weirwood hold" in out and "SKIP object_store" in out


def test_with_valid_purge_flag_seaweed_is_copied_but_weirwood_never(env):
    assert env.run("--go", "--weirwood-purge-verified", "2026-12-30", today=LATE_DAY) == 0
    got = tree(env.copied())
    assert any("object_store/1.dat" in p for p in got)
    assert any("filer_store/000001.ldb" in p for p in got)
    assert any("pvc-ccc_seaweedfs_alertmanager" in p for p in got)
    assert not any("weirwood" in p for p in got)


@pytest.mark.parametrize("flag,today", [("2026-12-29", LATE_DAY), ("2027-02-01", LATE_DAY), ("garbage", LATE_DAY),
                                        ("2026-12-30", D(2026, 12, 26))])
def test_bad_purge_flag_refuses_before_ssh(env, flag, today):
    assert env.run("--weirwood-purge-verified", flag, today=today) == 2
    assert env.shimlog() == ""


def test_exclude_option_and_unclassified_stop(env, capsys):
    env.w(env.lh / "mystery/x", b"1")
    assert env.run("--go") == 5
    assert tree(env.dest) == []                         # nothing copied
    assert "UNCLASSIFIED" in capsys.readouterr().out
    assert env.run("--go", "--allow-path", "mystery") == 0
    assert any(p.endswith("mystery/x") for p in tree(env.copied()))
    # --exclude removes a unit
    shutil.rmtree(env.dest / "manderly")
    assert env.run("--go", "--allow-path", "mystery", "--exclude", "local-path-provisioner/pvc-bbb_*") == 0
    assert not any("pvc-bbb" in p for p in tree(env.copied()))


def test_whitelist_filter_ends_with_exclude_all(env):
    args = gt.filter_args(["local-path-provisioner/pvc-a"], ["object_store"])
    assert args == ["--exclude=/object_store", "--include=/local-path-provisioner/",
                    "--include=/local-path-provisioner/pvc-a/***", "--exclude=*"]


# ------------------------------------------------------------------ dry run and rsync flags
def test_dry_run_prints_commands_and_writes_nothing(env, capsys):
    assert env.run("--bwlimit", "50000", "--cipher", "aes128-gcm@openssh.com") == 0
    out = capsys.readouterr().out
    assert tree(env.dest) == []
    assert "dry run, nothing written" in out
    plan = [l for l in out.splitlines() if l.startswith("PLAN: rsync")]
    assert len(plan) == 2                                       # one per root
    for l in plan:
        for flag in ("-aHAX", "--numeric-ids", "--partial", "--inplace", "--info=progress2", "--bwlimit=50000",
                     "aes128-gcm@openssh.com", "--rsync-path=sudo -n rsync", "manderly:"):
            assert flag in l, flag
        assert "--delete" not in l
    assert "du -sb" in env.shimlog()                          # sizes over ssh
    assert not any(l.startswith("rsync ") for l in env.shimlog().splitlines())  # no rsync ran
    assert "source " in out and "free" in out


def test_delete_only_when_asked(env):
    assert "--delete" in gt.rsync_pull_cmd("n", "/r", "/d/n/r", ["a"], [], "c", None, True)
    assert "--delete" not in gt.rsync_pull_cmd("n", "/r", "/d/n/r", ["a"], [], "c", None, False)


def test_space_check_refuses(env, monkeypatch, capsys):
    monkeypatch.setattr(gt, "free_bytes", lambda p: 1000)               # source is ~320 KB
    assert env.run("--go") == 3
    assert not any(l.startswith("rsync ") for l in env.shimlog().splitlines())
    assert tree(env.dest) == []
    monkeypatch.setattr(gt, "free_bytes", lambda p: 10**9)
    assert env.run() == 0


def test_check_space_boundary():
    gt.check_space(1300, 1000)
    with pytest.raises(gt.Refuse) as r:
        gt.check_space(1299, 1000)
    assert r.value.code == 3


# ------------------------------------------------------------------ copy, verify, restartability
def test_go_copies_and_verifies_a_quiesced_tree(env, capsys):
    assert env.run("--go", "--quiesced") == 0
    out = capsys.readouterr().out
    assert "VERIFIED" in out and "--delete" not in env.shimlog()
    meta = env.dest / "manderly/_gt_copy"
    s = json.loads((meta / f"{CHG}.summary.json").read_text())
    assert s["verified"] is True
    assert list(meta.glob("*.src.manifest")) and list(meta.glob("*.dest.manifest"))
    for p in meta.glob("*.diff"):
        assert p.read_text() == ""
    # counts and bytes per unit appear
    assert "pvc-aaa_monitoring_prometheus" in out and "src files" in out
    a = (env.dest / "manderly" / str(env.opt).lstrip("/") / "pvc-ddd_pds_pds-data/link")
    assert os.path.islink(a)


def test_flipped_byte_is_caught_even_when_rsync_would_skip_it(env, capsys):
    assert env.run("--go", "--quiesced") == 0
    victim = next(env.copied().rglob("chunks/0001"))
    st = os.stat(victim)
    data = bytearray(victim.read_bytes())
    data[1234] ^= 0x01
    victim.write_bytes(bytes(data))
    os.utime(victim, ns=(st.st_atime_ns, st.st_mtime_ns))     # same size, same mtime: quick-check can't see it
    capsys.readouterr()
    # a plain second rsync pass leaves the flipped byte alone ...
    assert env.run("--go", "--quiesced", "--verify", "none") == 0
    assert victim.read_bytes() == bytes(data)
    # ... and the manifest diff catches it
    assert env.run("--go", "--quiesced", "--verify-only") == 4
    out = capsys.readouterr().out
    assert "VERIFICATION FAILED" in out and "hash 1" in out
    diffs = "".join(p.read_text() for p in (env.dest / "manderly/_gt_copy").glob("*.diff"))
    assert "hash_differs\t./local-path-provisioner/pvc-aaa_monitoring_prometheus/chunks/0001" in diffs
    s = json.loads((env.dest / "manderly/_gt_copy" / f"{CHG}.summary.json").read_text())
    assert s["verified"] is False


def test_missing_and_extra_files_are_caught(env):
    assert env.run("--go", "--quiesced") == 0
    next(env.copied().rglob("wal/00000001")).unlink()
    (next(env.copied().rglob("chunks")) / "stray").write_text("x")
    assert env.run("--go", "--quiesced", "--verify-only") == 4
    diffs = "".join(p.read_text() for p in (env.dest / "manderly/_gt_copy").glob("*.diff"))
    assert "missing_in_dest" in diffs and "extra_in_dest" in diffs


def test_live_pass_reports_diff_but_is_not_verified(env, capsys):
    assert env.run("--go") == 0
    victim = next(env.copied().rglob("chunks/0001"))
    st = os.stat(victim)
    b = bytearray(victim.read_bytes()); b[5] ^= 1; victim.write_bytes(bytes(b))
    os.utime(victim, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert env.run("--go", "--verify-only") == 0
    out = capsys.readouterr().out
    assert "LIVE" in out and "not a verified copy" in out
    s = json.loads((env.dest / "manderly/_gt_copy" / f"{CHG}.summary.json").read_text())
    assert s["verified"] is False


def test_restartable_second_pass_copies_only_changes_and_keeps_extras_without_delete(env):
    assert env.run("--go") == 0
    stray = next(env.copied().rglob("chunks")) / "old-block"
    stray.write_text("compacted away on the node")
    env.w(env.lh / "local-path-provisioner/pvc-aaa_monitoring_prometheus/chunks/0002", b"new")
    assert env.run("--go") == 0
    assert stray.exists()                                   # no --delete by default
    assert next(env.copied().rglob("chunks/0002")).read_bytes() == b"new"
    assert env.run("--go", "--delete", "--quiesced") == 0   # the window pass
    assert not stray.exists()
    # --delete never removes what the whitelist does not cover
    (env.copied() / str(env.lh).lstrip("/") / "object_store").mkdir(parents=True, exist_ok=True)
    (env.copied() / str(env.lh).lstrip("/") / "object_store/keep").write_text("k")
    assert env.run("--go", "--delete") == 0
    assert (env.copied() / str(env.lh).lstrip("/") / "object_store/keep").exists()


def test_rsync_failure_exit_code_and_message(env, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_RSYNC_RC", "23")
    assert env.run("--go") == 6
    assert "Re-run the same command" in capsys.readouterr().out


def test_vanished_files_ok_on_live_pass_fatal_when_quiesced(env, monkeypatch):
    monkeypatch.setenv("FAKE_RSYNC_RC", "24")
    assert env.run("--go", "--verify", "none") == 0
    assert env.run("--go", "--verify", "none", "--quiesced") == 6


def test_quiesced_refuses_when_a_process_has_the_files_open(env):
    f = next(env.lh.rglob("chunks/0001"))
    p = subprocess.Popen(["sh", "-c", f"exec 3<{f}; exec sleep 30"])
    try:
        import time
        time.sleep(0.5)
        assert env.run("--go", "--quiesced") == 7
        assert not any(l.startswith("rsync ") for l in env.shimlog().splitlines())
    finally:
        p.kill(); p.wait()
    assert env.run("--go", "--quiesced") == 0


def test_two_nodes_in_parallel(env):
    assert env.run("--go", "--jobs", "2", nodes=("manderly", "payne")) == 0
    assert tree(env.dest / "manderly") and tree(env.dest / "payne")


# ------------------------------------------------------------------ restore plan
def test_restore_plan_prints_only(env, capsys):
    assert env.run("--go", "--weirwood-purge-verified", "2026-12-30", today=LATE_DAY) == 0
    open(env.log, "w").close()
    capsys.readouterr()
    # without the flag, SeaweedFS is held back in the restore too
    assert env.run("--restore-plan", today=LATE_DAY) == 0
    out = capsys.readouterr().out
    assert env.shimlog() == ""                                 # no ssh, no rsync
    plans = [l for l in out.splitlines() if l.startswith("  1. ") or l.startswith("  2. ")]
    assert len(plans) == 4                                     # dry + real, two roots
    real = [l for l in plans if "real:" in l]
    for l in plans:
        assert "--delete" not in l and "--rsync-path=sudo -n rsync" in l and "manderly:" in l
        assert "--include=/object_store" not in l and "--include=/filer_store" not in l
        if "longhorn" in l.split("manderly:")[1]:
            assert "--exclude=/object_store" in l and "--exclude=/filer_store" in l
    assert all(" -n -i" not in l for l in real) and all(" -n -i" in l for l in plans if "dry run" in l)
    assert "scaled to 0" in out
    # destination of the restore command is the node, source is under dest
    assert all(str(env.dest) in l.split("manderly:")[0] for l in plans)
    # gates still apply
    assert env.run("--restore-plan", today=D(2026, 12, 28)) == 2
    assert env.run("--restore-plan", nodes=("inchfield",)) == 2


def test_help_documents_gates(capsys):
    with pytest.raises(SystemExit):
        gt.main(["--help"])
    out = capsys.readouterr().out
    assert "--weirwood-purge-verified" in out and "2026-12-27..29" in out and "never inchfield".lower() in out.lower()
