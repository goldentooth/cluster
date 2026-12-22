import hashlib
import importlib.machinery
import importlib.util
import os

import pytest

HERE = os.path.dirname(__file__)
loader = importlib.machinery.SourceFileLoader("sdf", os.path.join(HERE, "sd-flash.py"))
spec = importlib.util.spec_from_loader("sdf", loader)
S = importlib.util.module_from_spec(spec)
loader.exec_module(S)

READER = "0bda:0109"
CFG = {"readers": [READER], "default_image": "img",
       "images": {"img": {"path": "/x", "sha256": "0" * 64, "label": "L"}}}


def fake_disk(root, dev="sda", ids=READER, usb=True, removable="1", sectors=32 * 2**21, holders=()):
    dev_dir = root / "devices" / ("platform/xhci/usb2/2-1" if usb else "platform/sata/ata1")
    iface = dev_dir / "2-1:1.0" / "host0" / "target" / "0:0:0:0"
    iface.mkdir(parents=True)
    if ids:
        v, p = ids.split(":")
        (dev_dir / "idVendor").write_text(v + "\n")
        (dev_dir / "idProduct").write_text(p + "\n")
    b = root / "block" / dev
    b.mkdir(parents=True)
    (b / "device").symlink_to(iface)
    (b / "removable").write_text(removable + "\n")
    (b / "size").write_text(f"{sectors}\n")
    (b / "holders").mkdir()
    for h in holders:
        (b / "holders" / h).write_text("")
    return root


@pytest.fixture
def mounts(tmp_path):
    m = tmp_path / "mounts"
    m.write_text("/dev/mmcblk0p2 / ext4 rw 0 0\n/dev/nvme0n1 /var/lib/longhorn ext4 rw 0 0\n")
    return str(m)


def test_listed_reader_with_card_passes(tmp_path, mounts):
    root = fake_disk(tmp_path / "sys")
    assert S.check_device("sda", CFG, str(root), mounts) == 32 * 2**30


@pytest.mark.parametrize("kw,why", [
    ({"ids": "abcd:1234"}, "not one of the listed readers"),
    ({"usb": False}, "not one of the listed readers"),
    ({"removable": "0"}, "not removable"),
    ({"sectors": 0}, "no card"),
    ({"sectors": 2**20}, "outside the card size limits"),
    ({"sectors": 1000 * 2**21}, "outside the card size limits"),
    ({"holders": ["dm-0"]}, "in use"),
])
def test_refusals(tmp_path, mounts, kw, why):
    root = fake_disk(tmp_path / "sys", **kw)
    with pytest.raises(S.Refused, match=why):
        S.check_device("sda", CFG, str(root), mounts)


@pytest.mark.parametrize("dev", ["nvme0n1", "mmcblk0", "sda1", "../sda", "sdb"])
def test_bad_names_or_missing(tmp_path, mounts, dev):
    root = fake_disk(tmp_path / "sys")
    with pytest.raises(S.Refused):
        S.check_device(dev, CFG, str(root), mounts)


def test_mounted_partition_refused(tmp_path):
    root = fake_disk(tmp_path / "sys")
    m = tmp_path / "m"
    m.write_text("/dev/sda1 /media/x vfat rw 0 0\n")
    with pytest.raises(S.Refused, match="mounted"):
        S.check_device("sda", CFG, str(root), str(m))


def test_unknown_current_image(tmp_path):
    cur = tmp_path / "current"
    cur.write_text("nope\n")
    with pytest.raises(S.Refused):
        S.current_image(CFG, str(cur))
    assert S.current_image(CFG, str(tmp_path / "missing"))[0] == "img"


def _setup_run(tmp_path, monkeypatch, card_content, image_bytes):
    img = tmp_path / "image.img"
    img.write_bytes(image_bytes)
    card = tmp_path / "card"
    card.write_bytes(card_content)
    cfg = {"readers": [READER], "default_image": "img",
           "images": {"img": {"path": str(img), "sha256": hashlib.sha256(image_bytes).hexdigest(), "label": "L"}}}
    pushes, cmds = [], []
    monkeypatch.setattr(S, "load_config", lambda: cfg)
    monkeypatch.setattr(S, "CURRENT", str(tmp_path / "none"))
    monkeypatch.setattr(S, "check_device", lambda dev, cfg: len(card_content))
    monkeypatch.setattr(S, "notify", lambda t, m, p="default": pushes.append((t, m, p)))
    monkeypatch.setattr(S.subprocess, "run", lambda a, **k: cmds.append(a))
    real_open = os.open
    monkeypatch.setattr(S.os, "open", lambda p, fl, *a: real_open(str(card) if p == "/dev/sda" else p, fl & ~os.O_EXCL, *a))
    real_sha = S.sha256_of
    monkeypatch.setattr(S, "sha256_of", lambda p, limit=None: real_sha(str(card) if p == "/dev/sda" else p, limit))
    return card, pushes, cmds


def test_run_writes_verifies_ejects(tmp_path, monkeypatch):
    data = os.urandom(3 << 20)
    card, pushes, cmds = _setup_run(tmp_path, monkeypatch, b"\xff" * (8 << 20), data)
    assert S.run("sda") == 0
    body = card.read_bytes()
    assert body[:len(data)] == data and body[-(1 << 20):] == b"\0" * (1 << 20)
    assert ["eject", "/dev/sda"] in cmds and ["wipefs", "-a", "/dev/sda"] in cmds
    assert pushes[-1][0].endswith("card ready") and "verified" in pushes[-1][1]


def test_run_skips_card_that_already_has_it(tmp_path, monkeypatch):
    data = os.urandom(1 << 20)
    card, pushes, cmds = _setup_run(tmp_path, monkeypatch, data + b"\x01" * (1 << 20), data)
    assert S.run("sda") == 0
    assert ["wipefs", "-a", "/dev/sda"] not in cmds and "already had it" in pushes[-1][1]


def test_run_bad_readback_is_a_failure(tmp_path, monkeypatch):
    data = os.urandom(1 << 20)
    card, pushes, cmds = _setup_run(tmp_path, monkeypatch, b"\0" * (4 << 20), data)
    monkeypatch.setattr(S, "sha256_of", lambda p, limit=None: "f" * 64)
    assert S.run("sda") == 1
    assert "FAILED" in pushes[-1][0] and ["eject", "/dev/sda"] not in cmds


def test_unlisted_disk_is_silent(tmp_path, monkeypatch):
    pushes = []
    monkeypatch.setattr(S, "load_config", lambda: CFG)
    monkeypatch.setattr(S, "check_device", lambda d, c: (_ for _ in ()).throw(S.Refused("sdb: USB x is not one of the listed readers")))
    monkeypatch.setattr(S, "notify", lambda *a: pushes.append(a))
    assert S.run("sdb") == 2 and pushes == []


def test_format_plan_follows_sd_spec():
    assert S.format_plan(32 * 2**30)[0:2] == ("fat32", 8192)
    assert S.format_plan(int(29.7 * 2**30))[0] == "fat32"
    fs, start, mkfs = S.format_plan(238 * 2**30)
    assert (fs, start) == ("exfat", 32768) and "128K" in mkfs and "16M" in mkfs


def test_current_name_accepts_jobs(tmp_path):
    cur = tmp_path / "current"
    cur.write_text("format\n")
    assert S.current_name(CFG, str(cur)) == "format"
    with pytest.raises(S.Refused):
        S.current_image(CFG, str(cur))


def _job_env(monkeypatch, tmp_path, name, run_result=None):
    cur = tmp_path / "current"
    cur.write_text(name + "\n")
    pushes, cmds = [], []
    monkeypatch.setattr(S, "load_config", lambda: CFG)
    monkeypatch.setattr(S, "CURRENT", str(cur))
    monkeypatch.setattr(S, "check_device", lambda d, c: 64 * 2**30)
    monkeypatch.setattr(S, "notify", lambda t, m, p="default": pushes.append((t, m, p)))
    monkeypatch.setattr(S, "zero", lambda d, n, size=0: cmds.append(["zero", d]))

    class R:
        returncode = 1
        stdout = run_result or ""
        stderr = ""
    monkeypatch.setattr(S.subprocess, "run", lambda a, **k: (cmds.append(a), R())[1])
    monkeypatch.setattr(S.os.path, "exists", lambda p: True)
    return pushes, cmds


def test_blank_job(monkeypatch, tmp_path):
    pushes, cmds = _job_env(monkeypatch, tmp_path, "blank")
    assert S.run("sda") == 0
    assert ["wipefs", "-a", "/dev/sda"] in cmds and ["zero", "/dev/sda"] in cmds and ["eject", "/dev/sda"] in cmds
    assert "blanked" in pushes[-1][1]


def test_format_job_partitions_then_mkfs(monkeypatch, tmp_path):
    pushes, cmds = _job_env(monkeypatch, tmp_path, "format")
    assert S.run("sda") == 0
    names = [c[0] for c in cmds]
    assert names.index("sfdisk") < names.index("mkfs.exfat")
    assert cmds[names.index("mkfs.exfat")][-1] == "/dev/sda1" and "EXFAT" in pushes[-1][1]


def test_test_job_genuine_and_counterfeit(monkeypatch, tmp_path):
    pushes, cmds = _job_env(monkeypatch, tmp_path, "test",
                            "Good news: The device `/dev/sda' is the real thing\n\t         *Usable* size: 59.48 GB (124735488 blocks)\n")
    assert S.run("sda") == 0 and "genuine, 59.48 GB usable" in pushes[-1][1]
    pushes, cmds = _job_env(monkeypatch, tmp_path, "test",
                            "Bad news: The device `/dev/sda' is a counterfeit of type limbo\nUsable size: 7.80 GB\n")
    assert S.run("sda") == 1 and "COUNTERFEIT" in pushes[-1][1] and ["eject", "/dev/sda"] not in cmds
