"""Filters for the ssh_ca role. Run on the controller; pure functions, tested by files/test_ssh_ca.py."""

import ipaddress
import json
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

    Returns a list of messages; empty means: every host in hostnames has a cert login newer than
    max_age_days and the CA-down drill is newer than max_age_days.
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

    for host in sorted(set(hostnames)):
        entry = ledger["nodes"].get(host)
        if not isinstance(entry, dict):
            problems.append("%s: no entry in the ledger (no proven certificate login)" % host)
            continue
        msg = check("%s cert_login_ok" % host, entry.get("cert_login_ok"))
        if msg:
            problems.append(msg)
    if "ca_down_drill" not in ledger:
        problems.append("ca_down_drill: missing from the ledger (the CA-down drill has not been recorded)")
    else:
        msg = check("ca_down_drill", ledger.get("ca_down_drill"))
        if msg:
            problems.append(msg)
    return problems


class FilterModule:
    def filters(self):
        return {
            "ssh_ca_principals_for": ssh_ca_principals_for,
            "ssh_ca_addr_allowed": ssh_ca_addr_allowed,
            "ssh_ca_login_problems": ssh_ca_login_problems,
            "ssh_ca_proof_problems": ssh_ca_proof_problems,
        }
