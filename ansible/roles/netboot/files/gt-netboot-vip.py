#!/usr/bin/python3
"""Float the Pi 4 netboot VIP between two hosts (ansible role netboot).

Not VRRP: Cilium's host BPF drops IP protocol 112 on these nodes. Instead:
- the primary holds the VIP whenever its own TFTP and HTTP services are active;
- the backup polls the primary's image server (http://<primary>:<port>/pi4.img.size)
  and takes the VIP only after FAILS misses in a row, while its own services are
  active; it gives it back as soon as the primary answers again.
Taking the VIP sends gratuitous ARP so the network learns the new owner at once.
A partition between the two can briefly give both the VIP; for TFTP that is harmless.

  gt-netboot-vip <vip>/<prefix> <iface> <role primary|backup> <peer_ip> <port>
"""
import subprocess
import sys
import signal
import time
import urllib.request

INTERVAL, FAILS = 2, 3


def sh(*a):
    return subprocess.run(a, capture_output=True, text=True)


SERVICES = ("gt-netboot-tftp", "gt-netboot-http")


def services_ok():
    # one unit per call: `systemctl is-active a b` succeeds if ANY of them is active
    return all(sh("systemctl", "is-active", "--quiet", u).returncode == 0 for u in SERVICES)


def peer_ok(peer, port):
    try:
        with urllib.request.urlopen(f"http://{peer}:{port}/pi4.img.size", timeout=2) as r:
            return r.status == 200
    except OSError:
        return False


def have(vip, iface):
    return f" {vip} " in sh("ip", "-o", "addr", "show", "dev", iface).stdout.replace("/", " ")


def take(cidr, iface):
    vip = cidr.split("/")[0]
    if not have(vip, iface):
        sh("ip", "addr", "add", cidr, "dev", iface)
        sh("arping", "-U", "-c", "3", "-I", iface, vip)
        print(f"took {vip}", flush=True)


def drop(cidr, iface):
    vip = cidr.split("/")[0]
    if have(vip, iface):
        sh("ip", "addr", "del", cidr, "dev", iface)
        print(f"released {vip}", flush=True)


def decide(role, mine_ok, peer_alive, misses):
    """True: hold the VIP."""
    if not mine_ok:
        return False
    if role == "primary":
        return True
    return misses >= FAILS


def main(cidr, iface, role, peer, port):
    # SIGTERM (systemctl stop/restart) must run the finally below and release the VIP
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
    misses = 0
    try:
        while True:
            alive = peer_ok(peer, port) if role == "backup" else True
            misses = 0 if alive else misses + 1
            (take if decide(role, services_ok(), alive, misses) else drop)(cidr, iface)
            time.sleep(INTERVAL)
    finally:
        drop(cidr, iface)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]))
