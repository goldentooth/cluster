"""Filters for the ssh_ca role. Run on the controller; pure functions, tested by files/test_ssh_ca.py."""

import ipaddress
import json
import re
import time
from datetime import datetime, timezone


def ssh_ca_principals_for(principals, group_names):
    """Principals (dict name -> {nodes: [group, ...]}) whose nodes include one of this host's groups."""
    groups = set(group_names or [])
    out = []
    for name, spec in (principals or {}).items():
        nodes = (spec or {}).get("nodes") or []
        if groups & set(nodes):
            out.append(name)
    return sorted(out)


def _addr(text):
    return ipaddress.ip_address(str(text).strip().split("%")[0])


def ssh_ca_addr_allowed(addr, cidrs):
    """True if addr lies inside one of cidrs (bare addresses count as /32 or /128)."""
    try:
        ip = _addr(addr)
    except ValueError:
        return False
    for c in cidrs or []:
        net = ipaddress.ip_network(str(c), strict=False)
        if ip.version == net.version and ip in net:
            return True
    return False


def ssh_ca_login_problems(lines, cidrs, user):
    """Read-only preflight over `Accepted ... for USER from ADDR` pairs ('user addr' per line)."""
    problems = []
    for line in str(lines or "").splitlines():
        parts = line.split()
        if not parts:
            continue
        if len(parts) != 2:
            problems.append("unreadable journal line: %r" % line)
            continue
        who, frm = parts
        if who != user:
            problems.append("%s logged in over ssh in the last 30 days (from %s); only %s is expected" % (who, frm, user))
        elif not ssh_ca_addr_allowed(frm, cidrs):
            problems.append("%s logged in from %s in the last 30 days, outside ssh_ca_allowed_sources" % (who, frm))
    return problems


def _when(text):
    t = datetime.fromisoformat(str(text).strip())
    if t.tzinfo is None:  # no zone written: taken as UTC
        t = t.replace(tzinfo=timezone.utc)
    return t.timestamp()


def ssh_ca_proof_problems(ledger_text, hostnames, max_age_days=7, now=None):
    """Why the proof ledger (infra/ssh-ca/agents/prove/prove-nodes) does NOT allow removing the plain keys.

    As strict as `prove-nodes check`: every host in hostnames has a recorded certificate login (not a failed
    attempt) newer than max_age_days, with a numeric serial and a principal starting with "agent-"; the CA-down
    drill is newer than max_age_days AND names (ca_down_drill_hosts) every one of the hosts. Times more than
    5 minutes in the future are refused. Returns a list of messages; empty means the ledger allows it.
    """
    now = time.time() if now is None else float(now)
    limit = float(max_age_days) * 86400
    try:
        ledger = json.loads(ledger_text)
    except (TypeError, ValueError) as e:
        return ["the proof ledger is not valid JSON (%s)" % e]
    if not isinstance(ledger, dict) or not isinstance(ledger.get("nodes"), dict):
        return ['the proof ledger has no "nodes" object']
    problems = []

    def check(label, value):
        if not value:
            return "%s: no time recorded" % label
        try:
            age = now - _when(value)
        except (TypeError, ValueError):
            return "%s: %r is not an ISO time" % (label, value)
        if age < -300:
            return "%s: %s is in the future" % (label, value)
        if age > limit:
            return "%s: %s is older than %s days" % (label, value, max_age_days)
        return None

    hosts = sorted(set(hostnames))
    for host in hosts:
        entry = ledger["nodes"].get(host)
        if not isinstance(entry, dict):
            problems.append("%s: no entry in the ledger (no proven certificate login)" % host)
            continue
        if "cert_login_ok" not in entry:
            problems.append("%s: the last attempt did not prove a certificate login (%s)"
                            % (host, entry.get("reason", "no reason recorded")))
            continue
        msg = check("%s cert_login_ok" % host, entry.get("cert_login_ok"))
        serial = entry.get("serial")
        if msg:
            problems.append(msg)
        elif isinstance(serial, bool) or not isinstance(serial, (int, float)):
            problems.append("%s: serial is missing or not a number" % host)
        else:
            principal = entry.get("principal")
            if not isinstance(principal, str) or not principal.startswith("agent-"):
                problems.append("%s: principal %r is not an agent- principal" % (host, principal))
    if "ca_down_drill" not in ledger:
        problems.append("ca_down_drill: missing from the ledger (the CA-down drill has not been recorded)")
    else:
        msg = check("ca_down_drill", ledger.get("ca_down_drill"))
        if msg:
            problems.append(msg)
    drill_hosts = ledger.get("ca_down_drill_hosts")
    if not isinstance(drill_hosts, list):
        problems.append("ca_down_drill_hosts: missing from the ledger (the drill must name the hosts it covered)")
    else:
        uncovered = [h for h in hosts if h not in drill_hosts]
        if uncovered:
            problems.append("ca_down_drill_hosts: the drill did not cover %s" % ", ".join(uncovered))
    return problems


def ssh_ca_ledger_file_problems(st, path, controller_uid):
    """Problems with the ledger FILE (a `stat` result's .stat dict, lstat-style: no symlink following)."""
    st = st or {}
    if not st.get("exists"):
        return ["cannot read the proof ledger %s: no such file" % path]
    problems = []
    if not st.get("isreg"):
        problems.append("the proof ledger %s is not a regular file" % path)
    if st.get("uid") != int(controller_uid):
        problems.append("the proof ledger %s is owned by uid %s, not by the user running ansible (uid %s)"
                        % (path, st.get("uid"), controller_uid))
    try:
        mode = int(str(st.get("mode")), 8)
    except ValueError:
        return problems + ["the proof ledger %s has an unreadable mode %r" % (path, st.get("mode"))]
    if mode & 0o077:
        problems.append("the proof ledger %s has mode %04o; it must be 0600 or stricter" % (path, mode & 0o7777))
    return problems


_BLOB = re.compile(r"[A-Za-z0-9+/=]{40,}")


def ssh_ca_keys_present_in(keys, text):
    """The entries of keys (public key lines, options allowed) whose key blob is a field of a live line of text."""
    live = set()
    for line in str(text or "").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            live.update(line.split())
    return [k for k in keys or [] if (m := _BLOB.search(k)) and m.group(0) in live]


class FilterModule:
    def filters(self):
        return {
            "ssh_ca_principals_for": ssh_ca_principals_for,
            "ssh_ca_addr_allowed": ssh_ca_addr_allowed,
            "ssh_ca_login_problems": ssh_ca_login_problems,
            "ssh_ca_proof_problems": ssh_ca_proof_problems,
            "ssh_ca_ledger_file_problems": ssh_ca_ledger_file_problems,
            "ssh_ca_keys_present_in": ssh_ca_keys_present_in,
        }
