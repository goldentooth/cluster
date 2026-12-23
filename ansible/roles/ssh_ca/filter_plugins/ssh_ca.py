"""Filters for the ssh_ca role. Run on the controller; pure functions, tested by files/test_ssh_ca.py."""

import base64
import ipaddress
import json
import os
import re
import stat
import struct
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
        elif isinstance(serial, bool) or not isinstance(serial, int):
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


def ssh_ca_ledger_gate_problems(path, proof_hosts, play_hosts, max_age_days=7, now=None):
    """Everything the removal gate needs from the ledger, computed here (on the controller) in one call:
    the proof age limit (0 < days <= 30), the hosts to prove and the play's hosts, the ledger file itself
    (lstat: regular file, owned by the user running ansible, 0600 or stricter, readable) and its content."""
    problems = []
    days = 7.0
    try:
        days = float(max_age_days)
        if not 0 < days <= 30:   # also false for NaN
            raise ValueError
    except (TypeError, ValueError):
        days = 7.0
        problems.append("ssh_ca_proof_max_age_days %r is not a number of days above 0 and at most 30" % (max_age_days,))
    proof_hosts = sorted(set(proof_hosts or []))
    if not proof_hosts:
        problems.append("no hosts in the inventory groups pi5, pi4 or k3s: nothing could have been proven")
    stray = sorted(set(play_hosts or []) - set(proof_hosts))
    if stray:
        problems.append("these play hosts are not in pi5, pi4 or k3s, so nothing could have proven them: %s" % ", ".join(stray))
    try:
        st = os.lstat(path)
        info = {"exists": True, "isreg": stat.S_ISREG(st.st_mode), "uid": st.st_uid, "mode": "%04o" % stat.S_IMODE(st.st_mode)}
    except OSError:
        info = {"exists": False}
    file_problems = ssh_ca_ledger_file_problems(info, path, os.getuid())
    if file_problems:
        return problems + file_problems
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError) as e:
        return problems + ["cannot read the proof ledger %s: %s" % (path, e)]
    return problems + ssh_ca_proof_problems(text, proof_hosts, days, now)


# ---------------------------------------------------------------- authorized_keys lines

_KEYTYPES = re.compile(r"^(ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)$")


def _blob_type(blob):
    """The key type written inside a base64 wire-format blob (None if it is not one)."""
    try:
        raw = base64.b64decode(blob, validate=True)
        n = struct.unpack(">I", raw[:4])[0]
        return raw[4:4 + n].decode("ascii")
    except (ValueError, struct.error, UnicodeDecodeError):
        return None


def _split_fields(line):
    """Whitespace-separated fields of an authorized_keys line, honouring double quotes (options hold spaces)."""
    fields, cur, quoted, i = [], "", False, 0
    while i < len(line):
        c = line[i]
        if quoted and c == "\\" and i + 1 < len(line):
            cur += c + line[i + 1]
            i += 2
            continue
        if c == '"':
            quoted = not quoted
        if c in " \t" and not quoted:
            if cur:
                fields.append(cur)
            cur = ""
        else:
            cur += c
        i += 1
    if quoted:
        return None
    if cur:
        fields.append(cur)
    return fields


def _split_options(text):
    opts, cur, quoted = [], "", False
    for c in text:
        if c == '"':
            quoted = not quoted
        if c == "," and not quoted:
            opts.append(cur)
            cur = ""
        else:
            cur += c
    opts.append(cur)
    return opts


def _parse_key_line(line):
    """(options, type, blob) of one authorized_keys line, or None. Options come first (if any), then the key
    type, then the blob; the blob must declare the same type. The comment is ignored."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    fields = _split_fields(line)
    if not fields:
        return None
    options = []
    if not _KEYTYPES.match(fields[0]):
        options = _split_options(fields[0])
        fields = fields[1:]
    if len(fields) < 2 or not _KEYTYPES.match(fields[0]) or _blob_type(fields[1]) != fields[0]:
        return None
    return options, fields[0], fields[1]


# The only option a break-glass key may carry. Anything else (from=, command=, restrict, cert-authority,
# principals=, no-touch-required, environment=, permitopen=...) makes it unusable from anywhere, or not a key.
BREAKGLASS_OPTIONS = {"verify-required"}


def ssh_ca_keys_present_in(keys, text):
    """The entries of keys (public key lines) that appear in text (an authorized_keys file) as a live line with the
    SAME key type and blob, and with no options but verify-required: a break-glass key must be usable from anywhere."""
    live = set()
    for line in str(text or "").splitlines():
        parsed = _parse_key_line(line)
        if parsed and set(parsed[0]) <= BREAKGLASS_OPTIONS:
            live.add((parsed[1], parsed[2]))
    out = []
    for k in keys or []:
        parsed = _parse_key_line(str(k))
        if parsed and (parsed[1], parsed[2]) in live:
            out.append(k)
    return out


def ssh_ca_keys_overlap(a, b):
    """Key lines that appear in both lists (same type and blob, whatever the options and comments)."""
    ids = {(p[1], p[2]) for x in b or [] if (p := _parse_key_line(str(x)))}
    return [x for x in a or [] if (p := _parse_key_line(str(x))) and (p[1], p[2]) in ids]


class FilterModule:
    def filters(self):
        return {
            "ssh_ca_principals_for": ssh_ca_principals_for,
            "ssh_ca_addr_allowed": ssh_ca_addr_allowed,
            "ssh_ca_login_problems": ssh_ca_login_problems,
            "ssh_ca_proof_problems": ssh_ca_proof_problems,
            "ssh_ca_ledger_file_problems": ssh_ca_ledger_file_problems,
            "ssh_ca_ledger_gate_problems": ssh_ca_ledger_gate_problems,
            "ssh_ca_keys_present_in": ssh_ca_keys_present_in,
            "ssh_ca_keys_overlap": ssh_ca_keys_overlap,
        }
