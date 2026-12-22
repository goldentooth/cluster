#!/usr/bin/python3
"""Goldentooth SD flashing station.

Plug one of Nathan's USB SD readers into a node and insert a card: udev starts
sd-flash@<dev>.service, which runs `sd-flash run <dev>`. The card is checked,
wiped, written with the node's current image, read back and compared, then
ejected, and a phone push says it is ready (or why not).

Only readers listed in /etc/sd-flash/config.json (USB vendor:product) are ever
touched; the udev rule matches the same list, and this script checks again.

  sd-flash list           images on this node, the current one marked
  sd-flash use <image>    choose what the next cards get
  sd-flash run <dev>      (udev/systemd) flash the card in /dev/<dev>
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


class Refused(Exception):
    pass


def load_config(path=CONFIG):
    with open(path) as f:
        return json.load(f)


def current_image(cfg, path=CURRENT):
    try:
        name = open(path).read().strip()
    except FileNotFoundError:
        name = cfg.get("default_image", "")
    if name not in cfg.get("images", {}):
        raise Refused(f"current image {name!r} is not one of {sorted(cfg.get('images', {}))}")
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
        name, img = current_image(cfg)
    except Refused as e:
        # an empty reader or an unlisted disk is not news; everything else is
        if "no card" not in str(e) and "not one of the listed readers" not in str(e):
            notify(f"{host}: card not written", str(e), "high")
        print(f"refused: {e}")
        return 2
    t0 = time.time()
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
            cur = current_image(cfg)[0]
        except Refused:
            cur = None
        for n, i in sorted(cfg["images"].items()):
            print(("* " if n == cur else "  ") + f"{n}: {i.get('label', '')}")
        return 0
    if len(argv) == 2 and argv[0] == "use":
        if argv[1] not in cfg["images"]:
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
