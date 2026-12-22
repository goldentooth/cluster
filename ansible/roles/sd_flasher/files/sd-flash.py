#!/usr/bin/python3
"""Goldentooth SD flashing station.

Plug one of Nathan's USB SD readers into a node and insert a card: udev starts
sd-flash@<dev>.service, which runs `sd-flash run <dev>`. The card is checked,
wiped, written with the node's current image, read back and compared, then
ejected, and a phone push says it is ready (or why not).

Only readers listed in /etc/sd-flash/config.json (USB vendor:product) are ever
touched; the udev rule matches the same list, and this script checks again.

  sd-flash list           images and jobs on this node, the current one marked
  sd-flash use <name>     choose what the next cards get: an image, or a job
  sd-flash run <dev>      (udev/systemd) do it to the card in /dev/<dev>

Jobs (besides writing images):
  blank    quick blank: partition tables and filesystem signatures gone, start and end
           zeroed (not a secure erase: a card's controller keeps remapped blocks out of reach)
  format   format the way the SD Association's formatter does: one MBR partition at the card's
           boundary unit, FAT32 with 32 KiB clusters up to 32 GiB (SDHC), exFAT with 128 KiB
           clusters above (SDXC); label SDCARD
  test     f3probe --destructive: real capacity and a counterfeit check (minutes), then blank
"""
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request

CONFIG = "/etc/sd-flash/config.json"
CURRENT = "/etc/sd-flash/current"
TOPIC = "/etc/sd-flash/ntfy-topic"
SYS = "/sys"
CHUNK = 4 << 20
MIN_BYTES = 1 << 30           # under 1 GiB: not an SD card we use
MAX_BYTES = 256 << 30         # over 256 GiB: refuse, it is likely not a card


JOBS = {
    "blank": "quick blank",
    "format": "format (FAT32 to 32 GiB, exFAT above; SD Association layout)",
    "test": "capacity and counterfeit test (f3probe), then blank",
}


class Refused(Exception):
    pass


def load_config(path=CONFIG):
    with open(path) as f:
        return json.load(f)


def current_name(cfg, path=None):
    try:
        name = open(path or CURRENT).read().strip()
    except FileNotFoundError:
        name = cfg.get("default_image", "")
    if name not in cfg.get("images", {}) and name not in JOBS:
        raise Refused(f"current choice {name!r} is not an image or a job")
    return name


def current_image(cfg, path=None):
    name = current_name(cfg, path)
    if name not in cfg.get("images", {}):
        raise Refused(f"current choice {name!r} is not an image")
    return name, cfg["images"][name]


def usb_ids(dev, sysroot=SYS):
    """vendor:product of the USB device that /dev/<dev> hangs off, or None."""
    path = os.path.realpath(os.path.join(sysroot, "block", dev, "device"))
    if "/usb" not in path:
        return None
    while path and path != "/":
        v, p = os.path.join(path, "idVendor"), os.path.join(path, "idProduct")
        if os.path.exists(v) and os.path.exists(p):
            return f"{open(v).read().strip().lower()}:{open(p).read().strip().lower()}"
        path = os.path.dirname(path)
    return None


def mounted_devices(mounts="/proc/mounts"):
    out = set()
    for line in open(mounts):
        src = line.split()[0]
        if src.startswith("/dev/"):
            out.add(os.path.basename(src))
    return out


def check_device(dev, cfg, sysroot=SYS, mounts="/proc/mounts"):
    """Every reason not to write /dev/<dev>; returns its size in bytes."""
    if not re.fullmatch(r"sd[a-z]+", dev):
        raise Refused(f"{dev}: not a whole USB disk name")
    base = os.path.join(sysroot, "block", dev)
    if not os.path.isdir(base):
        raise Refused(f"{dev}: no such disk")
    ids = usb_ids(dev, sysroot)
    allowed = {r.lower() for r in cfg.get("readers", [])}
    if ids is None or ids not in allowed:
        raise Refused(f"{dev}: USB {ids} is not one of the listed readers")
    if open(os.path.join(base, "removable")).read().strip() != "1":
        raise Refused(f"{dev}: not removable media")
    size = int(open(os.path.join(base, "size")).read().strip()) * 512
    if size == 0:
        raise Refused(f"{dev}: no card in the reader")
    if not MIN_BYTES <= size <= cfg.get("max_bytes", MAX_BYTES):
        raise Refused(f"{dev}: {size} bytes is outside the card size limits")
    busy = {d for d in mounted_devices(mounts) if d == dev or re.fullmatch(dev + r"\d+", d)}
    if busy:
        raise Refused(f"{dev}: mounted ({', '.join(sorted(busy))})")
    holders = os.path.join(base, "holders")
    if os.path.isdir(holders) and os.listdir(holders):
        raise Refused(f"{dev}: in use by {os.listdir(holders)}")
    return size


def sha256_of(path, limit=None):
    h, left = hashlib.sha256(), limit
    with open(path, "rb", buffering=0) as f:
        while left is None or left > 0:
            b = f.read(CHUNK if left is None else min(CHUNK, left))
            if not b:
                break
            h.update(b)
            if left is not None:
                left -= len(b)
    return h.hexdigest()


def write_card(devpath, image, card_bytes):
    isize = os.path.getsize(image)
    if isize > card_bytes:
        raise Refused(f"image is {isize} bytes, card only {card_bytes}")
    subprocess.run(["wipefs", "-a", devpath], check=True, capture_output=True)
    fd = os.open(devpath, os.O_WRONLY | os.O_EXCL)
    try:
        # zero the last MiB too, so no stale GPT backup header survives
        os.lseek(fd, card_bytes - (1 << 20), os.SEEK_SET)
        os.write(fd, b"\0" * (1 << 20))
        os.lseek(fd, 0, os.SEEK_SET)
        with open(image, "rb", buffering=0) as src:
            while True:
                b = src.read(CHUNK)
                if not b:
                    break
                os.write(fd, b)
        os.fsync(fd)
    finally:
        os.close(fd)
    # read back through a fresh open, after dropping the page cache for this disk
    subprocess.run(["blockdev", "--flushbufs", devpath], check=False, capture_output=True)
    return isize


GIB = 1 << 30


def format_plan(card_bytes):
    """(filesystem, partition start in sectors, mkfs argv tail) per the SD Association's layout."""
    if card_bytes <= 32 * GIB:      # SDHC: FAT32, 4 MiB boundary unit, 32 KiB clusters
        return "fat32", 8192, ["mkfs.vfat", "-F", "32", "-s", "64", "-n", "SDCARD"]
    return "exfat", 32768, ["mkfs.exfat", "-c", "128K", "-b", "16M", "-L", "SDCARD"]


def zero(devpath, card_bytes, n=16 << 20):
    fd = os.open(devpath, os.O_WRONLY | os.O_EXCL)
    try:
        for off in (0, max(0, card_bytes - n)):
            os.lseek(fd, off, os.SEEK_SET)
            os.write(fd, b"\0" * n)
        os.fsync(fd)
    finally:
        os.close(fd)


def job_blank(devpath, card_bytes):
    subprocess.run(["wipefs", "-a", devpath], check=True, capture_output=True)
    zero(devpath, card_bytes)
    # TRIM the whole card if the reader passes it through (USB readers mostly don't)
    trimmed = subprocess.run(["blkdiscard", "-f", devpath], capture_output=True).returncode == 0
    return "blanked" + (" and trimmed" if trimmed else "")


def job_format(devpath, card_bytes):
    job_blank(devpath, card_bytes)
    fs, start, mkfs = format_plan(card_bytes)
    ptype = "c" if fs == "fat32" else "7"
    subprocess.run(["sfdisk", "--quiet", "--label", "dos", devpath],
                   input=f"start={start}, type={ptype}\n", text=True, check=True, capture_output=True)
    subprocess.run(["udevadm", "settle"], check=False)
    part = devpath + "1"
    for _ in range(20):
        if os.path.exists(part):
            break
        time.sleep(0.5)
    subprocess.run(mkfs + [part], check=True, capture_output=True)
    return f"formatted {fs.upper()}, label SDCARD"


def job_test(devpath, card_bytes):
    r = subprocess.run(["f3probe", "--destructive", "--time-ops", devpath], capture_output=True, text=True)
    out = r.stdout + r.stderr
    usable = re.search(r"\*?Usable\*? size:\s*([0-9.]+ \w+)", out)
    if "is the real thing" in out:
        verdict = f"genuine, {usable.group(1) if usable else 'full size'} usable"
    elif "counterfeit" in out or "Bad news" in out:
        raise Refused(f"COUNTERFEIT or damaged: only {usable.group(1) if usable else '?'} usable. Bin it")
    else:
        raise Refused(f"f3probe gave no verdict (rc {r.returncode})")
    job_blank(devpath, card_bytes)
    return verdict + "; blanked"


JOB_FUNCS = {"blank": job_blank, "format": job_format, "test": job_test}


def notify(title, message, priority="default"):
    try:
        topic = open(TOPIC).read().strip()
    except OSError:
        return
    req = urllib.request.Request(f"https://ntfy.sh/{topic}", data=message.encode(),
                                 headers={"Title": title, "Priority": priority, "Tags": "floppy_disk"})
    try:
        urllib.request.urlopen(req, timeout=15).read()
    except OSError:
        pass


def run(dev):
    host = socket.gethostname()
    devpath = f"/dev/{dev}"
    cfg = load_config()
    try:
        size = check_device(dev, cfg)
        name = current_name(cfg)
    except Refused as e:
        # an empty reader or an unlisted disk is not news; everything else is
        if "no card" not in str(e) and "not one of the listed readers" not in str(e):
            notify(f"{host}: card not written", str(e), "high")
        print(f"refused: {e}")
        return 2
    t0 = time.time()
    if name in JOBS:
        print(f"{name} on {devpath}, {size} bytes")
        try:
            verdict = JOB_FUNCS[name](devpath, size)
        except (OSError, subprocess.CalledProcessError, Refused) as e:
            notify(f"{host}: card {name} FAILED", str(e), "high")
            print(f"failed: {e}")
            return 1
        subprocess.run(["sync"], check=False)
        subprocess.run(["eject", devpath], check=False, capture_output=True)
        notify(f"{host}: card ready", f"{JOBS[name]}: {verdict} in {int(time.time() - t0)} s. Take it out.")
        print(f"done: {name}: {verdict}")
        return 0
    img = cfg["images"][name]
    # a blank or different card differs in its first MiB: only a likely match gets the full read
    head = 1 << 20
    if (sha256_of(devpath, head) == sha256_of(img["path"], head)
            and sha256_of(devpath, os.path.getsize(img["path"])) == img["sha256"]):
        verdict = "already had it"
    else:
        print(f"writing {name} ({img['path']}) to {devpath}, {size} bytes")
        try:
            n = write_card(devpath, img["path"], size)
            got = sha256_of(devpath, n)
        except (OSError, subprocess.CalledProcessError, Refused) as e:
            notify(f"{host}: card write FAILED", f"{name}: {e}. Try another card.", "high")
            print(f"failed: {e}")
            return 1
        if got != img["sha256"]:
            notify(f"{host}: card write FAILED", f"{name}: read-back does not match. Bad card; bin it.", "high")
            print(f"verify failed: {got} != {img['sha256']}")
            return 1
        verdict = f"written and verified in {int(time.time() - t0)} s"
    subprocess.run(["sync"], check=False)
    subprocess.run(["eject", devpath], check=False, capture_output=True)
    notify(f"{host}: card ready", f"{img.get('label', name)}: {verdict}. Take it out.")
    print(f"done: {name}: {verdict}")
    return 0


def main(argv):
    if len(argv) >= 2 and argv[0] == "run":
        return run(argv[1])
    cfg = load_config()
    if argv[:1] == ["list"] or not argv:
        try:
            cur = current_name(cfg)
        except Refused:
            cur = None
        for n, i in sorted(cfg["images"].items()):
            print(("* " if n == cur else "  ") + f"{n}: {i.get('label', '')}")
        for n, label in JOBS.items():
            print(("* " if n == cur else "  ") + f"{n}: {label}")
        return 0
    if len(argv) == 2 and argv[0] == "use":
        if argv[1] not in cfg["images"] and argv[1] not in JOBS:
            print(f"no image {argv[1]!r}; see sd-flash list", file=sys.stderr)
            return 2
        with open(CURRENT, "w") as f:
            f.write(argv[1] + "\n")
        print(f"next cards get {argv[1]}")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
